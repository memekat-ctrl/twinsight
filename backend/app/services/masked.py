"""Phase 3 — static checks for MASKED faults (configuration concerns that current traffic results can hide).

Both checks are static, read the run's own package and the analysis's interface facts, and are generic (no scenario
knowledge). They are deliberately conservative: anything they cannot evaluate is reported as "not determined", never
guessed, and a later matching policy is a potential concern if earlier rules change — never proof that changing them
would break access.

A) policy_order_concerns — FortiGate policies, in configuration order, that match a TESTED flow on a firewall the flow
   crosses. The first match is the effective policy; a LATER matching policy whose action contradicts the requirement's
   expectation is a concern. Unsupported constructs before the effective policy → not determined.
   Exception (the ordinary rule order): for a flow that must be ALLOWED, a later CATCH-ALL deny — any source, any
   destination, every service (all / all / ALL) — is the explicit form of the implicit deny that follows every policy
   list anyway. It states no intent about this flow, so it is not a concern; it is recorded under catch_all_denies. A
   later deny that is narrower than that (a specific address or service) still is a concern.
B) vlan_path_gaps — for each endpoint on an access port: its VLAN must be allowed on every trunk end along the cabling
   to its gateway (a firewall VLAN subinterface or an SVI, each checked by its own role). Finds the gap even while
   another fault (e.g. a shut port) stops traffic earlier, so it is reported SEPARATELY from that fault.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from app.services.hygiene import _blocks
from app.services.interface_facts import fortios_interfaces
from app.services.network_facts import NetworkFacts, as_int, parse_vlans

CONCERN_NOTE = "Configuration concern, not a proven outcome."
# Predefined FortiGate services this check understands. Anything else is "not determined".
PREDEFINED = {"ALL": ("any", None), "ALL_TCP": ("tcp", None), "ALL_UDP": ("udp", None), "ALL_ICMP": ("icmp", None),
              "PING": ("icmp", None), "HTTP": ("tcp", {80}), "HTTPS": ("tcp", {443}), "SSH": ("tcp", {22}), "TELNET": ("tcp", {23}),
              "DNS": ("tcp/udp", {53}), "SMTP": ("tcp", {25}), "FTP": ("tcp", {21}), "RDP": ("tcp", {3389}), "SMB": ("tcp", {445}),
              "NTP": ("udp", {123}), "SNMP": ("udp", {161, 162}), "MS-SQL": ("tcp", {1433, 1434}), "MYSQL": ("tcp", {3306}),
              "LDAP": ("tcp", {389}), "LDAPS": ("tcp", {636})}
# Policy attributes that change matching in ways this check does not model → the policy is "not determined".
UNSUPPORTED_ATTRS = ("internet-service", "internet-service-src", "srcaddr-negate", "dstaddr-negate", "service-negate",
                     "users", "groups", "srcaddr6", "dstaddr6", "fsso-groups", "ztna-status")
# "icmptype" is not here: an ICMP service restricted to one type IS modelled, but only against a flow whose recorded
# packet carries its ICMP type (flow["icmp_type"]); without it the policy stays "not determined". "icmpcode" stays
# unsupported (the application's flows never pin a code).
UNSUPPORTED_SERVICE_ATTRS = ("iprange", "fqdn", "icmpcode", "sctp-portrange")
# FortiOS "set protocol IP" services match by IP protocol number; 0 means every protocol (the built-in ALL is defined
# exactly so: protocol IP, protocol-number 0). Other numbers are supported only where the tested flow can be compared.
IP_PROTOCOL_NUMBERS = {1: "icmp", 6: "tcp", 17: "udp"}


# ------------------------------------------------------------------ FortiGate static policy model
def _ports(spec: str) -> set[int] | None:
    """'1433' / '80-443' / several space-separated specs → destination ports. A SOURCE-port restriction ('1433:1-10')
    cannot be evaluated against a tested flow (no source-port evidence) → None, unless it is the full range."""
    out: set[int] = set()
    for part in spec.split():
        dst, _, src = part.partition(":")
        if src and src not in ("1-65535", "0-65535"):
            return None
        if "-" in dst:
            a, b = dst.split("-", 1)
            if not (a.isdigit() and b.isdigit()):
                return None
            out |= set(range(int(a), int(b) + 1))
        elif dst.isdigit():
            out.add(int(dst))
        else:
            return None
    return out


class FortiPolicies:
    """Address objects, groups, services and the ordered policies of one FortiGate configuration."""

    def __init__(self, text: str) -> None:
        self.addresses = _blocks(text, "firewall address")
        self.groups = _blocks(text, "firewall addrgrp")
        self.vips = set(_blocks(text, "firewall vip"))
        self.services = _blocks(text, "firewall service custom")
        self.service_groups = _blocks(text, "firewall service group")
        self.interfaces = set(fortios_interfaces(text))
        self.policies = list(_blocks(text, "firewall policy").items())    # configuration order = evaluation order

    def networks(self, name: str, depth: int = 0) -> list[ipaddress.IPv4Network] | None:
        """The subnets behind an address object or group; None when any part is unsupported (fqdn, geography, vip…)."""
        if name == "all":
            return [ipaddress.ip_network("0.0.0.0/0")]
        if name in self.vips or depth > 8:
            return None
        if name in self.groups:
            out: list[ipaddress.IPv4Network] = []
            for member in self.groups[name].get("member") or []:
                nets = self.networks(member, depth + 1)
                if nets is None:
                    return None
                out += nets
            return out
        attrs = self.addresses.get(name)
        if attrs is None:
            return None
        kind = (attrs.get("type") or ["ipmask"])[0]
        if kind in ("ipmask", "subnet") and attrs.get("subnet"):
            parts = attrs["subnet"]
            try:
                if len(parts) == 2:
                    return [ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False)]
                return [ipaddress.ip_network(parts[0], strict=False)]
            except ValueError:
                return None
        if kind == "iprange" and attrs.get("start-ip") and attrs.get("end-ip"):
            try:
                lo, hi = ipaddress.ip_address(attrs["start-ip"][0]), ipaddress.ip_address(attrs["end-ip"][0])
                return list(ipaddress.summarize_address_range(lo, hi))  # type: ignore[arg-type]
            except ValueError:
                return None
        return None

    def service(self, name: str, depth: int = 0) -> list[tuple[str, set[int] | None]] | None:
        """(protocol, ports or None=any) alternatives for a service; None when unsupported."""
        if name in self.service_groups and depth < 8:
            out: list[tuple[str, set[int] | None]] = []
            for member in self.service_groups[name].get("member") or []:
                alt = self.service(member, depth + 1)
                if alt is None:
                    return None
                out += alt
            return out
        attrs = self.services.get(name)
        if attrs is not None:
            if any(attrs.get(k) and attrs[k][0] not in ("", "0.0.0.0") for k in UNSUPPORTED_SERVICE_ATTRS):
                return None                                           # a constraint the flow evidence cannot be checked against
            if attrs.get("protocol", ["TCP/UDP/SCTP"])[0].upper() in ("ICMP", "ICMP6"):
                icmp_type = (attrs.get("icmptype") or [""])[0]
                if icmp_type == "":
                    return [("icmp", None)]                            # every ICMP type
                return [("icmp", {int(icmp_type)})] if icmp_type.isdigit() else None   # the set holds ICMP TYPES, not ports
            if attrs.get("protocol", [""])[0].upper() == "IP":
                number = (attrs.get("protocol-number") or ["0"])[0]
                if not number.isdigit():
                    return None
                if int(number) == 0:
                    return [("any", None)]                             # every IP protocol (how ALL is defined)
                proto = IP_PROTOCOL_NUMBERS.get(int(number))
                return [(proto, None)] if proto else None             # e.g. GRE (47): the flow evidence cannot be compared
            out = []
            for key, proto in (("tcp-portrange", "tcp"), ("udp-portrange", "udp")):
                if attrs.get(key):
                    ports = _ports(" ".join(attrs[key]))
                    if ports is None:
                        return None
                    out.append((proto, ports))
            return out or None
        if name.upper() in PREDEFINED:
            proto, ports = PREDEFINED[name.upper()]
            return [(p, ports) for p in proto.split("/")] if proto != "any" else [("any", None)]
        return None

    def matches(self, attrs: dict[str, list[str]], flow: dict, in_iface: str | None, out_iface: str | None) -> bool | None:
        """True / False, or None when this policy cannot be evaluated statically."""
        if (attrs.get("status") or ["enable"])[0] == "disable":
            return False
        if (attrs.get("schedule") or ["always"])[0] != "always":
            return None
        if any(attrs.get(k) and attrs[k][0] not in ("disable", "") for k in UNSUPPORTED_ATTRS):
            return None
        for key, iface in (("srcintf", in_iface), ("dstintf", out_iface)):
            names = attrs.get(key) or []
            if "any" in names:
                continue
            if any(n not in self.interfaces for n in names):
                return None                                           # a zone or unknown name: not modelled
            if iface is None or iface not in names:
                return False
        for key, ip in (("srcaddr", flow.get("src")), ("dstaddr", flow.get("dst"))):
            names = attrs.get(key) or []
            if not names or ip is None:
                return None
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return None
            nets: list[ipaddress.IPv4Network] = []
            for n in names:
                sub = self.networks(n)
                if sub is None:
                    return None
                nets += sub
            if not any(addr in net for net in nets):
                return False
        proto, port = str(flow.get("protocol") or "").lower(), flow.get("port")
        # A policy's service list is a union: the policy matches when ANY member matches the flow. A member that cannot
        # be modelled therefore hides nothing when another member matches; it only makes a non-match undecidable.
        alts: list[tuple[str, set[int] | None]] = []
        unsupported = False
        for n in attrs.get("service") or []:
            alt = self.service(n)
            if alt is None:
                unsupported = True
            else:
                alts += alt
        if not alts and not unsupported:
            return None
        hit, undecided = False, unsupported
        for p, ports in alts:
            if p != "any" and p != proto:
                continue
            if ports is None:
                hit = True
            elif proto == "icmp":                                     # `ports` holds the service's ICMP types
                icmp_type = flow.get("icmp_type")
                if icmp_type is None:
                    undecided = True                                  # the flow's ICMP type is not recorded
                elif int(icmp_type) in ports:
                    hit = True
            elif port is not None and int(port) in ports:
                hit = True
        if hit:
            return True
        return None if undecided else False


def is_catch_all(model: FortiPolicies, attrs: dict[str, list[str]]) -> bool:
    """A policy whose addresses are `all` on both sides and whose service list contains a service meaning every IP
    protocol (the built-in ALL, or a custom `protocol IP` service with number 0). Interfaces are not considered: a per-
    interface-pair cleanup deny is as much the ordinary pattern as an any/any one."""
    if (attrs.get("srcaddr") or []) != ["all"] or (attrs.get("dstaddr") or []) != ["all"]:
        return False
    for name in attrs.get("service") or []:
        alt = model.service(name)
        if alt and any(proto == "any" and ports is None for proto, ports in alt):
            return True
    return False


def static_flow(flow: dict, packet: dict | None) -> dict:
    """The flow as the static model compares it: the tested flow plus, for ICMP, the type of the packet the analysis
    recorded at the filter (so a service restricted to one ICMP type can be judged). Nothing is guessed: without a
    recorded packet the ICMP type stays unknown and such a service stays "not determined"."""
    out = dict(flow)
    if str(flow.get("protocol") or "").upper() == "ICMP" and out.get("icmp_type") is None:
        icmp_type = (packet or {}).get("icmpVar")
        if icmp_type is not None and str(icmp_type).lstrip("-").isdigit():
            out["icmp_type"] = int(icmp_type)
    return out


# FLOW: TwinSight's own reading of a FortiGate policy list for one flow: policies in configuration order, first
# match decides. It cross-checks the engine and finds later matching policies that the traffic result alone
# hides. A policy it cannot read before the deciding one means "not determined", not a guess.
def evaluate_policy_order(text: str, flow: dict, in_iface: str | None, out_iface: str | None, expected: str,
                          decided_policy: str | None = None, cross_checked: bool = False) -> dict[str, Any]:
    """Static evaluation of one firewall for one flow. Returns {"state": "determined" | "not_determined",
    "effective": id|None, "effective_action", "later": [...concerns...], "matched": [...], "verdicts": {id: True|False|None},
    "cross_check": "agrees" | "unavailable", "note"}. The verdict of EVERY policy is kept, so a closure can check the later
    policy's own verdict rather than its absence from the concern list."""
    model = FortiPolicies(text)
    matched, effective, note, verdicts = [], None, None, {}
    cross = "agrees" if cross_checked and decided_policy is not None else "unavailable"
    for pid, attrs in model.policies:
        verdict = model.matches(attrs, flow, in_iface, out_iface)
        verdicts[pid] = verdict
        if verdict is None and effective is None:
            return {"state": "not_determined", "effective": None, "effective_action": None, "later": [], "catch_all_denies": [], "matched": matched, "verdicts": verdicts,
                    "cross_check": cross, "note": f"Policy {pid} could not be evaluated statically (unsupported construct) before any effective policy was found."}
        if verdict:
            action = (attrs.get("action") or ["deny"])[0].lower()
            matched.append({"id": pid, "name": (attrs.get("name") or [""])[0], "action": action,
                            "catch_all": is_catch_all(model, attrs)})
            if effective is None:
                effective = matched[-1]
        elif verdict is None:
            note = (note or "") + f" Policy {pid} (after the effective policy) could not be evaluated statically."
    if effective is None:
        return {"state": "determined", "effective": None, "effective_action": "deny", "later": [], "catch_all_denies": [], "matched": matched, "verdicts": verdicts,
                "cross_check": cross, "note": "No policy matches statically; the implicit deny applies."}
    if decided_policy is not None and str(decided_policy) != str(effective["id"]):
        return {"state": "not_determined", "effective": None, "effective_action": None, "later": [], "catch_all_denies": [], "matched": matched, "verdicts": verdicts,
                "cross_check": "disagrees",
                "note": f"The static first match is policy {effective['id']}, but the analysis decided this flow with policy "
                        f"{decided_policy}; the static model is not trusted for this flow."}
    contradicts = {"allow": "deny", "deny": "accept"}.get(expected)
    contradicting = [m for m in matched[1:] if m["action"] == contradicts]
    # The ordinary rule order: a specific accept followed by a catch-all deny. That deny only restates the implicit deny
    # and says nothing about this flow in particular, so it is not reported as a masked concern (see module docstring).
    catch_all_denies = [m["id"] for m in contradicting if expected == "allow" and m["action"] == "deny" and m["catch_all"]]
    later = [m for m in contradicting if m["id"] not in catch_all_denies]
    if catch_all_denies:
        note = (note or "") + (f" Policy {', '.join(catch_all_denies)} (deny, all / all / every service) also matches later: the "
                               "ordinary catch-all deny that restates the implicit deny, not a configuration concern.")
    if cross == "unavailable":
        note = (note or "") + " The analysis's deciding policy for this exact flow could not be established, so the static first match is unverified."
    return {"state": "determined", "effective": effective["id"], "effective_action": effective["action"], "later": later,
            "catch_all_denies": catch_all_denies, "matched": matched, "verdicts": verdicts, "cross_check": cross,
            "note": note.strip() if note else None}


def policy_order_concerns(configs: dict[str, str], access_results: dict, expectations: dict[str, str],
                          decide, flow_text, diagnostics: dict | None = None) -> list[dict]:
    """One finding per (firewall, effective policy, later policy, expectation), listing the requirements and flows.
    `decide(flow, trace, node)` returns the analysis's deciding policy id for THAT flow at THAT firewall, or None.
    `diagnostics` (if given) receives every not-determined / skipped evaluation with its reason."""
    from app.services.config_edit import is_fortios
    concerns: dict[tuple, dict] = {}
    diag = diagnostics if diagnostics is not None else {}
    diag.setdefault("evaluated", 0); diag.setdefault("not_determined", []); diag.setdefault("unverified", 0); diag.setdefault("skipped", [])
    for code, result in access_results.items():
        expected = expectations.get(code, "allow")
        for flow in result.get("flows", []):
            for trace in flow.get("traces") or []:
                for hop in trace.get("hops") or []:
                    node = str(hop["node"]).lower()
                    text = configs.get(node)
                    if text is None:
                        continue
                    if not is_fortios(text):
                        if node not in diag["skipped"]:
                            diag["skipped"].append(node)                # only FortiGate policies are modelled
                        continue
                    in_iface = next((s.get("input_interface") for s in hop["steps"] if s.get("input_interface")), None)
                    out_iface = next((s.get("output_interface") for s in hop["steps"] if s.get("output_interface")), None)
                    packet = next((s.get("packet") for s in hop["steps"] if s.get("filter") and s.get("packet")), None)
                    sflow = static_flow(flow, packet)
                    decided = decide(flow, trace, node) if decide else None
                    ev = evaluate_policy_order(text, sflow, in_iface, out_iface, expected, decided, cross_checked=decided is not None)
                    diag["evaluated"] += 1
                    if ev["state"] != "determined":                    # conservative: nothing is claimed, but it is recorded
                        diag["not_determined"].append({"requirement": code, "firewall": node, "flow": flow_text(flow), "reason": ev["note"]})
                        continue
                    if ev["cross_check"] == "unavailable":
                        diag["unverified"] += 1
                    for later in ev["later"]:
                        key = (node, str(ev["effective"]), str(later["id"]), expected)
                        c = concerns.setdefault(key, {"node": node, "effective": ev["effective"], "effective_action": ev["effective_action"],
                                                      "later": later, "expected": expected, "codes": [], "flows": [], "in_iface": in_iface,
                                                      "out_iface": out_iface, "matched": ev["matched"], "note": ev["note"],
                                                      "cross_check": ev["cross_check"]})
                        if ev["cross_check"] != "agrees":
                            c["cross_check"] = "unavailable"
                        if code not in c["codes"]:
                            c["codes"].append(code)
                        ft = {"src": flow.get("src"), "dst": flow.get("dst"), "protocol": flow.get("protocol"), "port": flow.get("port"),
                              "start": flow.get("start"), "code": code, "in_iface": in_iface, "out_iface": out_iface, "text": flow_text(flow),
                              **({"icmp_type": sflow["icmp_type"]} if sflow.get("icmp_type") is not None else {})}
                        if ft not in c["flows"]:
                            c["flows"].append(ft)
    out = []
    for c in concerns.values():
        later, eff = c["later"], c["effective"]
        verb = "deny" if later["action"] == "deny" else "allow"
        agrees = (c["expected"] == "allow" and c["effective_action"] == "accept") or (c["expected"] == "deny" and c["effective_action"] == "deny")
        ids = [str(m["id"]) for m in c["matched"]]
        between = ids[ids.index(str(eff)) + 1: ids.index(str(later["id"]))] if str(eff) in ids and str(later["id"]) in ids else []
        out.append({"type": "policy_order_concern", "node": c["node"], "grouping_key": f"{c['node']}:policy-order:{eff}:{later['id']}",
                    "evidence": {"requirement_codes": list(c["codes"]), "source": "static policy-order check",
                                 "policy_order": {"firewall": c["node"], "effective_policy": eff, "effective_action": c["effective_action"],
                                                  "later_policy": later["id"], "later_name": later["name"], "later_action": later["action"],
                                                  "expected": c["expected"], "matched_in_order": c["matched"], "flows": c["flows"],
                                                  "cross_check": c["cross_check"], "note": c["note"]}},
                    "title": f"Configuration concern: policy {later['id']} could {verb} {', '.join(c['codes'])} if policy {eff} changes",
                    "summary": (f"On {c['node'].upper()}, policy {eff} ({c['effective_action']}) is the first policy matching "
                                f"{'; '.join(f['text'] for f in c['flows'][:2])}{' …' if len(c['flows']) > 2 else ''}"
                                f"{' — its action agrees with the requirement' if agrees else ' — note that its action does NOT agree with the requirement'}. "
                                f"A later policy, {later['id']}{' (' + later['name'] + ')' if later['name'] else ''}, also matches and would {verb} it. "
                                f"If policy {eff} were narrowed or removed, policy {later['id']} could take effect — unless another matching policy "
                                f"comes first"
                                f"{' (intervening matching policies: ' + ', '.join(between) + ')' if between else ''}. "
                                f"{'The static first match was confirmed by the analysis. ' if c['cross_check'] == 'agrees' else 'The static first match is unverified: the deciding policy for this exact flow could not be established. '}"
                                f"{CONCERN_NOTE}")})
    return out


# ------------------------------------------------------------------ VLAN path (static, from the analysis's interface facts)
def _gateways_for(facts: NetworkFacts, node: str, vlan: int, host_ip: str) -> list[str]:
    """Interfaces on `node` that terminate VLAN `vlan` AND whose subnet contains the host: a firewall/router VLAN
    subinterface (encapsulation) or a switch SVI (VlanN), each by its own role."""
    try:
        host = ipaddress.ip_address(host_ip)
    except ValueError:
        return []
    out = []
    for (n, iface), row in facts.interfaces.items():
        if n != node or not row.get("Primary_Address"):
            continue
        terminates = as_int(row.get("Encapsulation_VLAN")) == vlan or iface.lower() == f"vlan{vlan}"
        if not terminates:
            continue
        try:
            if host in ipaddress.ip_network(str(row["Primary_Address"]), strict=False):
                out.append(iface)
        except ValueError:
            continue
    return out


def _trunk_paths(facts: NetworkFacts, start: str, vlan: int, host_ip: str, limit: int = 6) -> tuple[list, bool]:
    """Simple paths of trunk cables from the access switch to a device terminating the VLAN for this host, bounded
    by `limit` hops. Returns (paths, truncated): `truncated` is True when an unexplored branch (cut by the limit) could
    still contain another route, so uniqueness is NOT established. Stops early once two paths are known."""
    paths: list = []
    truncated = False

    def walk(node, path, seen):
        nonlocal truncated
        if len(paths) >= 2:
            return                                                     # ambiguity established: no need to search on
        for (n, i), (peer, pi) in facts.cable.items():
            if n != node or peer in seen:
                continue
            if str((facts.row(n, i) or {}).get("Switchport_Mode", "")).upper() != "TRUNK":
                continue
            step = path + [(n, i, peer, pi)]
            if _gateways_for(facts, peer, vlan, host_ip):
                paths.append(step)
            elif len(step) >= limit:
                truncated = True                                       # a branch we did not follow to the end
            else:
                walk(peer, step, seen | {peer})
    walk(start, [], {start})
    return paths, truncated


def vlan_path_gaps(facts: NetworkFacts, assets: list[dict], access_results: dict, diagnostics: dict | None = None) -> list[dict]:
    """A finding (type missing_vlan, same evidence shape as the traffic diagnosis, so the two sources merge into ONE
    alert) for each (gateway, VLAN, trunk set) where an endpoint's access VLAN is explicitly NOT allowed on a trunk end
    along the ONLY path to its gateway. Unknown allowed-VLAN data, no gateway, several gateways or several paths →
    not determined (recorded in diagnostics, never reported as a gap)."""
    diag = diagnostics if diagnostics is not None else {}
    diag.setdefault("checked", 0); diag.setdefault("not_determined", [])
    codes_by_ip: dict[str, set[str]] = {}
    for code, result in access_results.items():
        for flow in result.get("flows", []):
            for ip in (flow.get("src"), flow.get("dst")):
                if ip:
                    codes_by_ip.setdefault(str(ip), set()).add(code)
    gaps: dict[tuple, dict] = {}
    for asset in assets:
        ip = asset.get("ip")
        if not ip:
            continue
        ports = facts.endpoint_ports(str(ip))
        switch_port = next((p for p in ports if as_int((facts.row(*p) or {}).get("Access_VLAN")) is not None), None)
        if switch_port is None:
            continue
        vlan = as_int(facts.row(*switch_port).get("Access_VLAN"))
        label = asset.get("display_name") or asset.get("id")
        diag["checked"] += 1
        paths, truncated = _trunk_paths(facts, switch_port[0], vlan, str(ip))
        if not paths:
            diag["not_determined"].append({"host": label, "vlan": vlan, "reason": "no device terminating this VLAN for the host's network was found along trunk cables"
                                           + (" within the search limit" if truncated else "")})
            continue
        if len(paths) > 1:
            diag["not_determined"].append({"host": label, "vlan": vlan, "reason": f"{len(paths)} trunk paths lead to a gateway; the check does not choose one"})
            continue
        if truncated:
            diag["not_determined"].append({"host": label, "vlan": vlan, "reason": "one trunk path was found, but the search limit cut an unexplored branch "
                                                                                 "that could hold another route; uniqueness is not established"})
            continue
        [path] = paths
        gw_node = path[-1][2]
        gw_ifaces = _gateways_for(facts, gw_node, vlan, str(ip))
        if len(gw_ifaces) != 1:
            diag["not_determined"].append({"host": label, "vlan": vlan, "reason": f"{len(gw_ifaces)} interfaces on {gw_node} terminate VLAN {vlan} for this network"})
            continue
        gw_iface = gw_ifaces[0]
        parent_ok = "." not in gw_iface or gw_iface.split(".")[0] == path[-1][3]   # dotted subinterface: its parent must be the cabled port
        if not parent_ok:
            diag["not_determined"].append({"host": label, "vlan": vlan, "reason": f"gateway {gw_node} {gw_iface} is not on the cabled port {path[-1][3]}"})
            continue
        trunks: dict[str, Any] = {}
        unknown, missing, unsupported = [], False, None
        for idx, (n, i, peer, pi) in enumerate(path):
            gateway_link = idx == len(path) - 1
            for dev, iface in ((n, i), (peer, pi)):
                row = facts.row(dev, iface) or {}
                mode = str(row.get("Switchport_Mode", "")).upper()
                if mode != "TRUNK":
                    if gateway_link and (dev, iface) == (peer, pi):
                        continue                                        # the gateway-facing end: checked by its own role above
                    unsupported = f"{dev} {iface} is {mode.lower() or 'not a switchport'}" + (f" (access VLAN {row.get('Access_VLAN')})" if row.get("Access_VLAN") is not None else "")
                    break
                allowed = row.get("Allowed_VLANs")
                trunks[f"{dev} {iface}"] = allowed
                if allowed is None:
                    unknown.append(f"{dev} {iface}")                    # unknown is NOT "allows none"
                elif vlan not in parse_vlans(allowed):
                    missing = True
            if unsupported:
                break
        if unsupported:
            diag["not_determined"].append({"host": label, "vlan": vlan, "reason": f"unsupported link on the path: {unsupported}; both ends of an "
                                                                                 "intermediate switch link must be trunks"})
            continue
        if unknown:
            diag["not_determined"].append({"host": label, "vlan": vlan, "reason": f"allowed VLANs unknown on {', '.join(unknown)}"})
            continue
        if not missing:
            continue
        key = (gw_node, vlan, tuple(sorted(trunks)))
        g = gaps.setdefault(key, {"vlan": vlan, "gateway": gw_node, "gateway_interface": gw_iface, "trunks": trunks,
                                  "switch_port": list(switch_port), "hosts": [], "codes": set(), "switch": switch_port[0],
                                  "parent_verified": "." in gw_iface})
        g["hosts"].append({"id": asset.get("id"), "label": label, "ip": str(ip), "port": switch_port[1]})
        g["codes"] |= codes_by_ip.get(str(ip), set())
    out = []
    for g in gaps.values():
        trunk_text = ", ".join(f"{k} allows {v if v != '' else 'none'}" for k, v in g["trunks"].items())
        hosts = ", ".join(f"{h['label']} ({h['port']})" for h in g["hosts"])
        out.append({"type": "missing_vlan", "node": g["switch"], "grouping_key": f"{g['switch']}:trunk-vlan:{g['vlan']}",
                    "evidence": {"requirement_codes": sorted(g["codes"]), "source": "static VLAN-path check", "sources": ["static VLAN-path check"],
                                 "missing_vlan": {"vlan": g["vlan"], "gateway": g["gateway"], "gateway_interface": g["gateway_interface"],
                                                  "switch_port": g["switch_port"], "trunks": g["trunks"], "hosts": g["hosts"],
                                                  "gateway_parent_verified": g["parent_verified"]}},
                    "title": f"VLAN {g['vlan']} missing from trunk (static check)",
                    "summary": (f"{hosts} {'is' if len(g['hosts']) == 1 else 'are'} in VLAN {g['vlan']}, whose gateway for their network is "
                                f"{g['gateway'].upper()} {g['gateway_interface']}, but VLAN {g['vlan']} is not allowed on every trunk end of the only "
                                f"trunk path between them ({trunk_text}). Found statically from the configuration; traffic may currently stop "
                                f"earlier for another reason. {CONCERN_NOTE}")})
    return out


def merge_vlan_findings(network: list[dict], static: list[dict]) -> list[dict]:
    """ONE alert per VLAN gap: when the traffic diagnosis and the static check found the same gap (same VLAN and trunk
    set), keep the diagnosis finding and attach the static evidence; otherwise add the static finding."""
    def sig(f: dict) -> tuple:
        m = f["evidence"]["missing_vlan"]
        return (m.get("vlan"), tuple(sorted(str(k).lower() for k in (m.get("trunks") or {}))))
    merged = list(network)
    diagnosed = {sig(f): f for f in merged if f["type"] == "missing_vlan"}
    for s in static:
        twin = diagnosed.get(sig(s))
        if twin is None:
            merged.append(s)
            continue
        ev = twin["evidence"]
        ev["sources"] = sorted(set(ev.get("sources") or ["traffic diagnosis"]) | {"static VLAN-path check"})
        ev["missing_vlan"]["hosts"] = s["evidence"]["missing_vlan"].get("hosts")
        ev["requirement_codes"] = sorted(set(ev.get("requirement_codes") or []) | set(s["evidence"].get("requirement_codes") or []))
        twin["summary"] += " The static VLAN-path check finds the same gap from the configuration alone."
    return merged
