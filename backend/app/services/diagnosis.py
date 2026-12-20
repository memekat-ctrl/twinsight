"""Turn failed requirement checks into findings.

Rules (each one fires only when the evidence for it is present):
- policy_deny        an allowed connection is denied, and testFilters names the deny policy (named or
                     unnamed: "Matched policy named NAME: ID" or "Matched policy ID"). When the
                     firewall's configuration also shows a later policy that accepts the same flow,
                     policy_order_block.py turns it into policy_order_blocks_access;
- no_policy_permits  an allowed connection is denied, but no named policy matched (implicit
                     deny). The route used at that firewall is reported, because a missing
                     route can send traffic to the wrong interface (lesson S4);
- missing_route      denied after leaving through the DEFAULT route, the firewall has no more
                     specific route to the destination, and a direct layer-3 neighbour owns the
                     destination's network through a different interface (S4);
- port_shutdown      the destination's own interface or its switch port is shut down in the
                     configuration (S7); or the next hop the traffic could not reach is an address
                     configured on an interface that is administratively down (a shut gateway);
- missing_route (NO_ROUTE)  a router has no route covering the destination (confirmed from its route
                     table). The finding separates that fact from POSSIBLE upstream causes, which are
                     reported but not confirmed: the network's gateway interface is shut (so no route
                     can exist yet; whether it will be advertised afterwards cannot be known), or the
                     owner has the network connected and the routing exchange does not carry it. A
                     missing advertisement is never asserted from NO_ROUTE alone;
- missing_vlan       all three facts hold: the trace fails on a gateway VLAN interface for VLAN X,
                     the destination's switch port is in VLAN X, and the trunk from that switch to
                     the gateway does not carry VLAN X (S5); or the source cannot reach its gateway
                     SVI and every cabled trunk out of the source switch explicitly excludes its VLAN;
- connectivity_failure  any other failure. The symptom is reported, not a guessed cause; when the
                     trace names an unreached next hop, what the analysis knows about that address
                     (owner up / not configured anywhere) is added as evidence, not as a diagnosis;
- excess_access      forbidden traffic gets through. Violations whose evidence names the SAME
                     permitting policy are grouped into one finding (shared-evidence grouping).
"""
import re
from typing import Any

from app.services.network_facts import NetworkFacts, as_int, parse_vlans
from app.services.requirements_check import DENIED, SUCCESS

# The engine's filter trace names the deciding FortiGate policy in one of two forms:
#   "Matched policy named WS_TO_APP: 2"               (a policy with a name)
#   "Matched policy 1"                                (a policy without a name: the id is its only handle)
# Both are read; an unnamed policy is reported by its id alone. The id is the policy's key on the device (FortiOS keeps
# it when policies are reordered), so a finding that names "policy 1" stays correct after a move.
POLICY_MATCH = re.compile(r"Matched policy named\s*(?P<name>.*?)\s*:\s*(?P<id>\w+)\b"
                          r"|Matched policy\s+(?P<bare_id>\w+)\b")


def policy_from_trace(text: str) -> tuple[str | None, str | None]:
    """(policy id, policy name or None) from a filter trace, or (None, None) when no policy is named in it."""
    match = POLICY_MATCH.search(text or "")
    if not match:
        return None, None
    if match.group("bare_id") is not None:
        return match.group("bare_id"), None
    name = match.group("name").strip(" '\"")
    return match.group("id"), name or None


def _flow_text(flow: dict) -> str:
    port = "" if flow["port"] is None else f"/{flow['port']}"
    return f"{flow['src_label']} → {flow['dst_label']} {flow['protocol']}{port}"


def _decision_hop(trace: dict, actions: set[str]) -> dict | None:
    """The hop where a filter step with one of `actions` happened, with its interfaces.
    Additive since evidence-preservation 1: that step's own action, type and the packet recorded at it."""
    for hop in trace["hops"]:
        received = next((s["input_interface"] for s in hop["steps"] if s["input_interface"]), None)
        forwarded = next((s["output_interface"] for s in hop["steps"] if s["output_interface"]), None)
        routes = [r for s in hop["steps"] for r in s["routes"]]
        for step in hop["steps"]:
            if step["action"] in actions and step["filter"]:
                return {"node": hop["node"], "input_interface": received or step["input_interface"],
                        "output_interface": forwarded, "filter": step["filter"],
                        "filter_type": step["filter_type"] or "", "routes": routes,
                        "action": step["action"], "step_type": step.get("step_type"),
                        "packet": step.get("packet")}
    return None


# A filter step's own action, and the testFilters answers that agree with it (the engine answers PERMIT / DENY;
# the other spellings are accepted so that an answer is judged by what it means, never by its spelling).
STEP_TO_FILTER_ACTION = {"PERMITTED": "permit", "DENIED": "deny"}
ACTION_FAMILY = {"PERMIT": "permit", "ACCEPT": "permit", "ALLOW": "permit",
                 "DENY": "deny", "REJECT": "deny", "DROP": "deny"}
LOOKUP_VERIFIED = "verified"                     # exact filter + packet at the filter, and it agrees with the step
LOOKUP_LEGACY = "legacy"                         # original packet through the interface: NOT verified for NAT
UNCERTAIN = ("mismatch", "no_rows", "query_failed", "packet_incomplete", "not_possible")


# FLOW: The honest fallback of the rule lookup. When the deciding rule cannot be confirmed it is left unnamed and
# the reason is stored; the finding still reports what the trace showed, without blaming a specific rule.
def _unidentified(lookup: dict, evidence: list | None = None) -> dict[str, Any]:
    """The deciding rule is not identified. The trace's own outcome is untouched by this: an unidentified or
    contradicting lookup never makes traffic denied or permitted, it only leaves the rule unnamed."""
    return {"policy_id": None, "policy_name": None, "action": None, "evidence": evidence or [], "lookup": lookup}


def _from_rows(rows: list[dict], point: dict, lookup: dict) -> dict[str, Any]:
    if not rows:
        return _unidentified({**lookup, "status": "no_rows", "reason": "the engine returned no row for this filter"})
    action = str(rows[0].get("Action"))
    lookup = {**lookup, "line": None if rows[0].get("Line_Content") is None else str(rows[0].get("Line_Content"))}
    # FLOW: Agreement guard. The engine is asked twice (the trace, then a test of that filter) and a rule is named
    # only when the second answer agrees with the first. A contradiction names nothing and is kept as evidence.
    expected = STEP_TO_FILTER_ACTION.get(str(point.get("action") or "").upper())
    family = ACTION_FAMILY.get(action.strip().upper())
    if expected and family != expected:
        why = (f"the lookup answered {action} for a step the trace records as {point['action']}" if family
               else f"the lookup's action {action!r} is not recognised, so agreement with {point['action']} is unconfirmed")
        return _unidentified({**lookup, "status": "mismatch", "lookup_action": action, "reason": why}, rows)
    text = "\n".join(str(r.get("Trace", "")) for r in rows)
    # FLOW: A FortiGate policy id and name come only from the engine's own "Matched policy" text. Cisco devices get
    # no id here; their deciding line is matched to the configuration text later (asa_acl.refine_finding).
    policy_id, policy_name = policy_from_trace(text)
    return {"policy_id": policy_id, "policy_name": policy_name, "action": action, "evidence": rows, "lookup": lookup}


# FLOW: Finds the rule that decided one flow. It re-tests the exact filter with the packet as it looked at that
# hop (after any address translation), because testing the original packet can name the wrong rule behind NAT.
def lookup_policy(gateway, point: dict, flow: dict) -> dict[str, Any]:
    """Ask Batfish which rule decided this exact flow at this exact filter step.

    Verified path (traces recorded since evidence-preservation 1): the trace's own device, filter, entry interface
    and the packet AS RECORDED AT THAT FILTER (after any translation the engine applied before it), every packet field
    pinned. The answer must agree with the step's own action, otherwise nothing is named (`mismatch`).
    Legacy path (no packet recorded at the step, or a gateway without the exact lookup): the original flow through
    the interface spec, as before; marked `legacy` because it is not NAT-aware. Errors never escape: a failed lookup
    is recorded as uncertainty and the trace outcome stands."""
    from app.services.batfish_gateway import PacketIncomplete

    node, entry, filt = point.get("node"), point.get("input_interface"), point.get("filter")
    base = {"device": node, "filter": filt, "filter_type": point.get("filter_type") or None, "entry_interface": entry,
            "trace_action": point.get("action"), "line": None}
    packet = point.get("packet")
    if packet and filt and entry and hasattr(gateway, "test_filter_packet"):
        lookup = {**base, "method": "trace_filter_packet", "status": LOOKUP_VERIFIED, "packet_checked": packet}
        try:
            rows = gateway.test_filter_packet(node, filt, f"@enter({node}[{entry}])", packet)
        except PacketIncomplete as exc:
            return _unidentified({**lookup, "status": "packet_incomplete", "reason": str(exc)})
        except Exception as exc:  # query failure: uncertainty, never a denial
            return _unidentified({**lookup, "status": "query_failed",
                                  "reason": str(getattr(exc, "message", None) or exc)[:500]})
        rows = [r for r in rows if r.get("Filter_Name") in (None, filt)]   # exactly this filter
        return _from_rows(rows, point, lookup)

    reason = ("no packet was recorded at this filter step (trace stored before evidence-preservation 1 or engine "
              "detail missing)" if not packet else "the exact filter lookup is not available")
    lookup = {**base, "method": "legacy_interface_original_packet", "status": LOOKUP_LEGACY, "reason": reason,
              "packet_checked": {k: flow.get(k) for k in ("src", "dst", "protocol", "port")}}
    egress = "EGRESS" in (point.get("filter_type") or "").upper() or "OUTGOING" in (filt or "").upper()
    interface = point.get("output_interface") if egress else entry
    if not interface or not entry:
        return _unidentified({**lookup, "status": "not_possible", "reason": reason + "; no interface to ask about"})
    try:
        rows = gateway.test_filters(node, f"@{'out' if egress else 'in'}({interface})", f"@enter({node}[{entry}])",
                                    flow["src"], flow["dst"], flow["protocol"], flow["port"])
    except Exception as exc:
        return _unidentified({**lookup, "status": "query_failed",
                              "reason": str(getattr(exc, "message", None) or exc)[:500]})
    return _from_rows(rows, point, lookup)   # on success the status stays "legacy", never "verified"


def _policy_phrase(policy: dict) -> str:
    if not policy["policy_id"]:
        return "an unidentified rule"
    return f"policy {policy['policy_id']}" + (f" ({policy['policy_name']})" if policy["policy_name"] else "")


def _missing_route(facts: NetworkFacts, code: str, flow: dict, point: dict, evidence: dict) -> dict | None:
    node, out_if, dst = point["node"], point["output_interface"], flow["dst"]
    if facts.has_specific_route(node, dst):
        return None
    for link in facts.neighbours(node):
        if link["interface"] == out_if:
            continue
        owned = facts.networks_owned(link["remote_node"], dst)
        if not owned:
            continue
        network, next_hop = owned[0], (link["remote_ips"] or [None])[0]
        fix = f" Restore a route to {network} via {next_hop}." if next_hop else ""
        return {"type": "missing_route", "node": node, "grouping_key": f"{node}:route:{network}",
                "evidence": {**evidence, "missing_route": {"node": node, "network": network,
                                                            "expected_interface": link["interface"],
                                                            "next_hop": next_hop, "neighbour": link["remote_node"],
                                                            "used_interface": out_if}},
                "title": "Required access fails: missing route",
                "summary": (f"{code}: {_flow_text(flow)} fails because {node.upper()} has no route to {network}. "
                            f"It used the default route out {out_if}, where no policy permits it, although "
                            f"{link['remote_node'].upper()} owns {network} through {node.upper()} "
                            f"{link['interface']}.{fix}")}
    return None


def _port_shutdown(facts: NetworkFacts, code: str, flow: dict, evidence: dict) -> dict | None:
    for node, iface in facts.endpoint_ports(flow["dst"]):
        row = facts.row(node, iface)
        if row is not None and row.get("Admin_Up") is False:
            return {"type": "port_shutdown", "node": node, "grouping_key": f"{node}:shutdown:{iface}",
                    "evidence": {**evidence, "shutdown_interface": {"node": node, "interface": iface,
                                                                    "admin_up": False, "active": row.get("Active")}},
                    "title": "Required access fails: port shut down",
                    "summary": (f"{code}: {_flow_text(flow)} fails because {node.upper()} {iface}, on the path to "
                                f"{flow['dst_label']}, is shut down in the configuration.")}
    return None


def _missing_vlan(facts: NetworkFacts, code: str, flow: dict, trace: dict, evidence: dict) -> dict | None:
    if not trace["hops"]:
        return None
    gateway = trace["hops"][-1]["node"].lower()
    gw_iface = next((st["output_interface"] for st in reversed(trace["hops"][-1]["steps"]) if st["output_interface"]), None)
    vlan = as_int((facts.row(gateway, gw_iface) or {}).get("Encapsulation_VLAN")) if gw_iface else None
    if vlan is None:
        return None                                                      # fact 1 missing
    ports = facts.endpoint_ports(flow["dst"])
    switch_port = next((p for p in ports if as_int((facts.row(*p) or {}).get("Access_VLAN")) is not None), None)
    if switch_port is None or as_int(facts.row(*switch_port).get("Access_VLAN")) != vlan:
        return None                                                      # fact 2 missing
    switch = switch_port[0]
    trunks = [(n, i) for (n, i), (peer, _pi) in facts.cable.items()
              if n == switch and peer == gateway
              and str((facts.row(n, i) or {}).get("Switchport_Mode", "")).upper() == "TRUNK"]
    if not trunks or any(vlan in parse_vlans(facts.row(*t).get("Allowed_VLANs")) for t in trunks):
        return None                                                      # fact 3 missing
    allowed = {f"{n} {i}": facts.row(n, i).get("Allowed_VLANs") for n, i in trunks}
    trunk_text = ", ".join(f"{k} allows {v or 'none'}" for k, v in allowed.items())
    return {"type": "missing_vlan", "node": switch, "grouping_key": f"{switch}:trunk-vlan:{vlan}",
            "evidence": {**evidence, "missing_vlan": {"vlan": vlan, "gateway": gateway, "gateway_interface": gw_iface,
                                                      "switch_port": list(switch_port), "trunks": allowed}},
            "title": f"Required access fails: VLAN {vlan} missing from trunk",
            "summary": (f"{code}: {_flow_text(flow)} fails at {gateway.upper()} {gw_iface}. VLAN {vlan} is missing "
                        f"from the {switch.upper()} ↔ {gateway.upper()} trunk ({trunk_text}), while "
                        f"{flow['dst_label']}'s port {switch_port[1]} is in VLAN {vlan}.")}


UNREACHED_NEXT_HOP = {"INSUFFICIENT_INFO", "NEIGHBOR_UNREACHABLE"}


def _exit_point(trace: dict) -> dict:
    """Where the trace ends: the last hop, the interface it left by (if any) and the next hop it tried."""
    last = trace["hops"][-1] if trace["hops"] else {"node": "?", "steps": []}
    iface = next((s["output_interface"] for s in reversed(last["steps"]) if s.get("output_interface")), None)
    next_hop = next((s.get("next_hop") for s in reversed(last["steps"]) if s.get("next_hop")), None)
    return {"node": str(last["node"]), "output_interface": iface, "next_hop": next_hop}


def _source_trunk_vlan_gap(facts: NetworkFacts, code: str, flow: dict, trace: dict, evidence: dict) -> dict | None:
    """A source-side drop can prevent the trace from ever reaching a switch or gateway."""
    if trace["disposition"] not in UNREACHED_NEXT_HOP or len(trace["hops"]) != 1:
        return None
    exit_point = _exit_point(trace)
    source_port = (exit_point["node"].lower(), exit_point["output_interface"])
    if source_port[0] not in facts.endpoint_nodes or source_port not in facts.endpoint_ports(flow["src"]):
        return None
    switch_port = facts.cable.get(source_port)
    access = facts.row(*switch_port) if switch_port else None
    if not access or access.get("Active") is not True or str(access.get("Switchport_Mode", "")).upper() != "ACCESS":
        return None
    vlan = as_int(access.get("Access_VLAN"))
    gateway = facts.interface_with_address(exit_point["next_hop"]) if exit_point["next_hop"] else None
    if vlan is None or not gateway or gateway["active"] is not True:
        return None
    svi = re.fullmatch(r"Vlan(\d+)", gateway["interface"], re.IGNORECASE)
    if not svi or int(svi[1]) != vlan:
        return None

    switch, access_port = switch_port
    trunks = {}
    gateway_uplinks = []
    for (node, interface), (peer, peer_interface) in facts.cable.items():
        if node != switch or interface == access_port or peer in facts.endpoint_nodes:
            continue
        row = facts.row(node, interface) or {}
        allowed = row.get("Allowed_VLANs")
        # An unknown or potentially forwarding alternative makes the cause inconclusive.
        if str(row.get("Switchport_Mode", "")).upper() != "TRUNK" or allowed is None:
            return None
        allowed_vlans = parse_vlans(allowed)
        if (not allowed_vlans and str(allowed).strip().lower() not in ("", "none")) or vlan in allowed_vlans:
            return None
        trunks[f"{node} {interface}"] = str(allowed)
        remote = facts.row(peer, peer_interface) or {}
        if (peer == gateway["node"] and row.get("Active") is True and remote.get("Active") is True
                and str(remote.get("Switchport_Mode", "")).upper() == "TRUNK"
                and vlan in parse_vlans(remote.get("Allowed_VLANs"))):
            gateway_uplinks.append(interface)
    if not gateway_uplinks:
        return None

    return {
        "type": "missing_vlan", "node": switch, "grouping_key": f"{switch}:trunk-vlan:{vlan}",
        "evidence": {**evidence, "exit_point": exit_point, "next_hop": gateway, "missing_vlan": {
            "vlan": vlan, "gateway": gateway["node"], "gateway_interface": gateway["interface"],
            "switch_port": list(switch_port), "trunks": trunks, "gateway_uplinks": gateway_uplinks,
        }},
        "title": f"Required access fails: VLAN {vlan} missing from source switch uplinks",
        "summary": (f"{code}: {_flow_text(flow)} fails before reaching the gateway {gateway['address']} "
                    f"({gateway['node'].upper()} {gateway['interface']}). The source is cabled to "
                    f"{switch.upper()} {access_port} in VLAN {vlan}, but VLAN {vlan} is excluded "
                    f"from every cabled trunk out of that switch ({', '.join(trunks)})."),
    }


def _gateway_shutdown(facts: NetworkFacts, code: str, flow: dict, trace: dict, evidence: dict) -> dict | None:
    """The next hop could not be reached and its address is configured on an interface that is shut down."""
    if trace["disposition"] not in UNREACHED_NEXT_HOP:
        return None
    exit_point = _exit_point(trace)
    if not exit_point["next_hop"]:
        return None
    owner = facts.interface_with_address(exit_point["next_hop"])
    if owner is None or owner["admin_up"] is not False:
        return None
    node, iface = owner["node"], owner["interface"]
    return {"type": "port_shutdown", "node": node, "grouping_key": f"{node}:shutdown:{iface}",
            "evidence": {**evidence, "exit_point": exit_point,
                         "shutdown_interface": {"node": node, "interface": iface, "admin_up": False,
                                                "active": owner["active"], "address": exit_point["next_hop"],
                                                "role": "next hop"}},
            "title": "Required access fails: port shut down",
            "summary": (f"{code}: {_flow_text(flow)} fails because the next hop {exit_point['next_hop']}, which "
                        f"{exit_point['node'].upper()} tried to reach from {exit_point['output_interface']}, is the "
                        f"address of {node.upper()} {iface}, and that interface is shut down in the configuration.")}


def _no_route(facts: NetworkFacts, code: str, flow: dict, trace: dict, evidence: dict) -> dict | None:
    """NO_ROUTE at a router: the missing route is confirmed from the route table; the upstream cause is reported
    as a possibility only, with the evidence that supports or limits it."""
    if trace["disposition"] != "NO_ROUTE":
        return None
    exit_point = _exit_point(trace)
    node, dst = exit_point["node"].lower(), flow["dst"]
    if facts.has_specific_route(node, dst):
        return None   # the route table contradicts the trace: say nothing more than the symptom
    owners = facts.network_owners(dst, exclude_node=node)
    if not owners:
        return None   # no analysed network device owns a network containing the destination: cause not establishable
    # The gateway candidates: an up one decides (redundant gateways need only one up); all shut → the network is down.
    up = [o for o in owners if o["admin_up"] is not False]
    owner = up[0] if up else owners[0]
    network = owner["network"]
    link = facts.link_to(node, owner["node"])
    next_hop = (link["remote_ips"] or [None])[0] if link else None
    owner_has_connected = facts.has_specific_route(owner["node"], dst)
    if not up:
        state = "gateway_down"
        shut = ", ".join(f"{o['node'].upper()} {o['interface']} ({o['address']})" for o in owners)
        upstream = (f"the network's gateway interface {shut} is shut down, so {owner['node'].upper()} has no connected "
                    f"route to {network} and cannot pass one on; traffic for {dst} would be dropped there even if "
                    f"{node.upper()} had a route. Bringing that interface up comes first; whether {node.upper()} then "
                    f"learns the route cannot be determined from this analysis.")
        fix = ""   # a static route elsewhere would not restore delivery while the gateway is shut
    elif owner_has_connected:
        state = "not_learned"
        upstream = (f"{owner['node'].upper()} has {network} connected on {owner['interface']}, but {node.upper()} learns "
                    f"no route to it: the routing exchange between them does not carry it (not advertised, filtered, "
                    f"or a routing construct the analysis does not model).")
        fix = (f" A static route on {node.upper()} to {network} via {next_hop} would restore this flow only; it would not "
               f"give other routers a route." if next_hop else "")
    else:
        state = "owner_without_route"
        upstream = (f"{owner['node'].upper()} {owner['interface']} is configured in {network} but has no route for it "
                    f"in this analysis; the reason is not determined.")
        fix = ""
    return {"type": "missing_route", "node": node, "grouping_key": f"{node}:route:{network}",
            "evidence": {**evidence, "exit_point": exit_point,
                         "missing_route": {"node": node, "network": network, "destination": dst, "basis": "no_route",
                                           "used_interface": None, "expected_interface": link["interface"] if link else None,
                                           "next_hop": next_hop, "neighbour": owner["node"],
                                           "owner": owner, "owners": owners, "owner_has_connected_route": owner_has_connected,
                                           "upstream_state": state}},
            "title": "Required access fails: missing route",
            "summary": (f"{code}: {_flow_text(flow)} fails because {node.upper()} has no route to {network} "
                        f"(confirmed from its route table). Possible upstream cause, not confirmed: {upstream}{fix}")}


def _next_hop_note(facts: NetworkFacts | None, trace: dict) -> tuple[str, dict | None]:
    """For the generic finding: what the analysis knows about an unreached next hop (evidence, not a cause)."""
    if facts is None or trace["disposition"] not in UNREACHED_NEXT_HOP:
        return "", None
    exit_point = _exit_point(trace)
    ip = exit_point["next_hop"]
    if not ip:
        return "", None
    owner = facts.interface_with_address(ip)
    if owner is None:
        return (f" The next hop {ip} is not an address of any analysed interface.",
                {"ip": ip, "owner": None})
    state = "up" if owner["active"] else "not active"
    return (f" The next hop {ip} is the address of {owner['node'].upper()} {owner['interface']}, which is {state}; "
            f"the analysis found no connection to it from {exit_point['node'].upper()} {exit_point['output_interface']} "
            "(check the cabling between them).", {"ip": ip, "owner": owner})


def _allow_failure(gateway, code: str, result: dict, facts: NetworkFacts | None = None) -> dict:
    flow = next(f for f in result["flows"] if set(f["dispositions"]) and set(f["dispositions"]) != {"ACCEPTED"})
    trace = next(t for t in flow["traces"] if t["disposition"] != "ACCEPTED")
    base = {"requirement_codes": [code], "flow": {k: flow[k] for k in ("src", "dst", "protocol", "port", "start")},
            "trace": trace}
    if trace["disposition"] in DENIED and (point := _decision_hop(trace, {"DENIED"})):
        policy = lookup_policy(gateway, point, flow)
        evidence = {**base, "decision_point": point, "policy": policy}
        node = point["node"].upper()
        if policy["policy_id"] and str(policy["action"]).upper().startswith("DENY"):
            return {"type": "policy_deny", "node": point["node"], "evidence": evidence,
                    # FLOW: The grouping key names the cause (this firewall, this policy), not the requirement. Each failing
                    # requirement still gets its own finding here; findings that share a cause are shown as one tracked issue
                    # on the Alerts page (issues.py).
                    "grouping_key": f"{point['node']}:policy:{policy['policy_id']}",
                    "title": "Required access blocked by a firewall policy",
                    "summary": f"{code}: {_flow_text(flow)} is blocked at {node} by {_policy_phrase(policy)}."}
        default_used = any("0.0.0.0/0" in r for r in point["routes"])
        if default_used and facts is not None and (found := _missing_route(facts, code, flow, point, evidence)):
            return found
        route_note = ""
        if default_used:
            route_note = (f" It left {node} through {point['output_interface']} using the default route "
                          "0.0.0.0/0; check whether a more specific route is missing.")
        return {"type": "no_policy_permits", "node": point["node"], "evidence": evidence, "grouping_key": None,
                "title": "Required access blocked: no policy permits it on this path",
                "summary": (f"{code}: {_flow_text(flow)} is blocked at {node} (in {point['input_interface']}, "
                            f"out {point['output_interface']}): no firewall policy permits it there.{route_note}")}
    if facts is not None:
        for rule in (lambda: _port_shutdown(facts, code, flow, base), lambda: _missing_vlan(facts, code, flow, trace, base),
                     lambda: _source_trunk_vlan_gap(facts, code, flow, trace, base),
                     lambda: _gateway_shutdown(facts, code, flow, trace, base), lambda: _no_route(facts, code, flow, trace, base)):
            if found := rule():
                return found
    exit_point = _exit_point(trace)
    iface = exit_point["output_interface"]
    where = f"{exit_point['node'].upper()}" + (f" ({iface})" if iface else "")
    note, next_hop = _next_hop_note(facts, trace)
    evidence = {**base, "next_hop": next_hop} if next_hop else base
    return {"type": "connectivity_failure", "node": exit_point["node"], "evidence": evidence, "grouping_key": None,
            "title": "Required access fails",
            "summary": (f"{code}: {_flow_text(flow)} fails with {trace['disposition']} at {where}. "
                        f"This is the symptom; its cause is not diagnosed yet.{note}")}


def _violation(gateway, code: str, result: dict) -> dict:
    flows = [f for f in result["flows"] if set(f["dispositions"]) & SUCCESS]
    flow = flows[0]
    trace = next(t for t in flow["traces"] if t["disposition"] in SUCCESS)
    point = _decision_hop(trace, {"PERMITTED"})
    policy = lookup_policy(gateway, point, flow) if point else {"policy_id": None, "policy_name": None,
                                                                 "action": None, "evidence": []}
    key = f"{point['node']}:policy:{policy['policy_id']}" if point and policy["policy_id"] else None
    return {"code": code, "key": key, "node": point["node"] if point else None, "policy": policy,
            "flows": [{k: f[k] for k in ("src", "dst", "protocol", "port", "start", "dispositions")} for f in flows],
            "example": _flow_text(flow), "trace": trace, "decision_point": point}


def diagnose(gateway, results: dict[str, dict], expected: dict[str, str],
             facts: NetworkFacts | None = None) -> list[dict]:
    """results: requirement code -> check result. expected: code -> allow/deny."""
    findings = []
    violations = []
    for code, result in results.items():
        if result["status"] != "fail":
            continue
        if expected[code] == "allow":
            findings.append(_allow_failure(gateway, code, result, facts))
        else:
            violations.append(_violation(gateway, code, result))
    # FLOW: Forbidden-traffic violations ARE merged at this point: every requirement broken through the same
    # permitting policy becomes one finding. A violation whose rule was not identified stays a finding of its own.
    groups: dict[str | None, list[dict]] = {}
    for v in violations:
        groups.setdefault(v["key"], []).append(v)
    for key, items in groups.items():
        if key is None:
            for v in items:
                findings.append({"type": "excess_access", "node": v["node"], "grouping_key": None,
                                 "evidence": {"requirement_codes": [v["code"]], "violations": [v]},
                                 "title": "Forbidden traffic gets through",
                                 "summary": (f"{v['code']}: forbidden traffic gets through, for example {v['example']}. "
                                             "The permitting rule was not identified.")})
            continue
        codes = sorted(v["code"] for v in items)
        policy, node = items[0]["policy"], items[0]["node"].upper()
        findings.append({"type": "excess_access", "node": items[0]["node"], "grouping_key": key,
                         "evidence": {"requirement_codes": codes, "violations": items},
                         "title": "Forbidden traffic allowed by a firewall policy",
                         "summary": (f"{_policy_phrase(policy).capitalize()} on {node} lets through traffic that "
                                     f"{len(codes)} requirement{'s' if len(codes) > 1 else ''} forbid: "
                                     f"{', '.join(codes)}.")})
    return findings
