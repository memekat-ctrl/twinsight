"""Turn access requirements into Batfish traffic checks.

How requirement scopes become concrete test traffic (same approach as the tested scripts):
- a host scope ("app-s", /32 with an asset)       -> that endpoint, starting at its own node;
- a network scope ("it", /24)                     -> the modelled endpoints inside it (a sample);
- a network with no modelled endpoint left
  ("other_it" = IT minus IT-PC)                   -> a few addresses injected where the network
                                                     enters its gateway, e.g. @enter(i-fw[vlan10]).
"Any" protocols/ports use the tested probe set (TCP 22/443/1433, UDP 53, ICMP) and are
labelled "sample". Results never claim more than was actually tested.
"""
import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from app.services import management
from app.services.batfish_gateway import BatfishQueryError

# FLOW: The two outcome sets every verdict rests on. SUCCESS: the traffic got through (including leaving the
# modelled network). DENIED: a firewall or access-list filter stopped it. Every other outcome (no route, next
# hop unreachable ...) is in neither set: not delivered, but not blocked by a rule either.
SUCCESS = {"ACCEPTED", "DELIVERED_TO_SUBNET", "EXITS_NETWORK"}
DENIED = {"DENIED_IN", "DENIED_OUT"}
ANY_PROBES: list[tuple[str, int | None]] = [("TCP", 22), ("TCP", 443), ("TCP", 1433), ("UDP", 53), ("ICMP", None)]
DEFAULT_PORTS = {"TCP": [22, 443, 1433], "UDP": [53], "ICMP": [None]}
INTERFACE_NAME = re.compile(r"^(?P<node>[^\[]+)\[(?P<iface>[^\]]+)\]$")


@dataclass(frozen=True)
class Host:
    ip: str
    start: str      # Batfish start location ("" for a device target: it can only be a destination)
    label: str      # shown to people
    modelled: bool  # a real endpoint device (True) or an address injected at a gateway (False)
    device: str | None = None   # set when the target is a NETWORK DEVICE's own interface address (an explicit scope)


def _endpoints(assets: list[dict]) -> list[dict]:
    return [a for a in assets if a.get("ip")]


def _gateways(interface_rows: list[dict], endpoint_nodes: set[str]) -> dict[str, tuple[str, str, str]]:
    """network -> (node, interface, gateway ip), only on non-endpoint devices."""
    found = {}
    for row in interface_rows:
        match = INTERFACE_NAME.match(str(row.get("Interface", "")))
        address = row.get("Primary_Address")
        if not match or not address or match["node"] in endpoint_nodes:
            continue
        iface = ipaddress.ip_interface(str(address))
        found[str(iface.network)] = (match["node"], match["iface"], str(iface.ip))
    return found


def build_scope_hosts(scopes: dict, assets: list[dict], interface_rows: list[dict]) -> dict[str, dict]:
    by_id = {a["id"]: a for a in assets}
    endpoints = _endpoints(assets)
    endpoint_nodes = {str(a["batfish_node"]).lower() for a in endpoints}
    gateways = _gateways(interface_rows, endpoint_nodes)
    device_ips = management.device_addresses(interface_rows, assets)
    result: dict[str, dict] = {}
    for name, scope in scopes.items():
        if scope.get("asset_id") in by_id and not by_id[scope["asset_id"]].get("ip") and scope.get("address"):
            # Explicit device target: an address of a network device itself (destination only, never a source).
            a = by_id[scope["asset_id"]]
            node = str(a["batfish_node"]).lower()
            if device_ips.get(str(scope["address"])) == node:
                result[name] = {"hosts": [Host(str(scope["address"]), "", f"{a['display_name']} ({scope['address']})", True, node)],
                                "exact": True, "note": f"{a['display_name']} itself is the target; a device target can only be a destination"}
            else:
                result[name] = {"hosts": [], "exact": True,
                                "note": f"{scope['address']} is not an address of {a['display_name']} in this analysis"}
            continue
        if scope.get("asset_id") in by_id:
            a = by_id[scope["asset_id"]]
            if not a.get("ip"):
                result[name] = {"hosts": [], "exact": True, "note": f"{a['display_name']} is a network device: give the address to target (scope 'address')"}
                continue
            result[name] = {"hosts": [Host(a["ip"], a["batfish_node"], a["display_name"], True)],
                            "exact": True, "note": None}
            continue
        network = ipaddress.ip_network(scope["prefix"], strict=False)
        excluded = {str(ipaddress.ip_address(x)) for x in scope.get("exclude_ips", [])}
        inside = [a for a in endpoints
                  if ipaddress.ip_address(a["ip"]) in network and a["ip"] not in excluded]
        if inside:
            result[name] = {"hosts": [Host(a["ip"], a["batfish_node"], a["display_name"], True) for a in inside],
                            "exact": False, "note": "modelled hosts in this network (sample)"}
            continue
        gateway = gateways.get(str(network))
        if gateway is None:
            result[name] = {"hosts": [], "exact": False, "note": "no modelled host or gateway for this network"}
            continue
        node, iface, gw_ip = gateway
        taken = excluded | {gw_ip} | {a["ip"] for a in endpoints}
        candidates = [str(h) for h in network.hosts() if str(h) not in taken]
        picks = list(dict.fromkeys([candidates[0], candidates[len(candidates) // 2], candidates[-1]])) if candidates else []
        result[name] = {"hosts": [Host(ip, f"@enter({node}[{iface}])", f"{ip} (entering {node}[{iface}])", False)
                                  for ip in picks],
                        "exact": False, "note": f"sample addresses injected at {node}[{iface}]"}
    return result


def probes(requirement: dict) -> tuple[list[tuple[str, int | None]], bool]:
    """Return (protocol, port) pairs and whether they are only a sample."""
    protocols, ports = requirement.get("ip_protocols"), requirement.get("destination_ports")
    if protocols == "any" and ports == "any":
        return list(ANY_PROBES), True
    if protocols == "any":
        return [(p, port) for port in ports for p in ("TCP", "UDP")] + [("ICMP", None)], True
    if ports == "any":
        return [(p, port) for p in protocols for port in DEFAULT_PORTS[p]], True
    pairs = []
    for p in protocols:
        for port in ([None] if p == "ICMP" else ports):
            if (p, port) not in pairs:
                pairs.append((p, port))
    return pairs, False


def check_requirement(gateway, requirement: dict, scope_hosts: dict[str, dict],
                      device_ips: dict[str, str] | None = None) -> dict[str, Any]:
    sources = [h for s in requirement["sources"] for h in scope_hosts[s]["hosts"] if not h.device]
    destinations = [h for d in requirement["destinations"] for h in scope_hosts[d]["hosts"]]
    notes = sorted({scope_hosts[s]["note"] for s in requirement["sources"] + requirement["destinations"]
                    if scope_hosts[s]["note"]})
    if any(h.device for s in requirement["sources"] for h in scope_hosts[s]["hosts"]):
        notes.append("A device target cannot be a traffic source; it was left out.")
    if not sources or not destinations:
        return {"status": "unknown", "coverage": "not_tested", "disposition": None, "flows": [],
                "notes": notes + ["Nothing to test: a scope has no host."], "blocked_by_policy": None}
    pairs, sampled = probes(requirement)
    exact = all(scope_hosts[s]["exact"] for s in requirement["sources"] + requirement["destinations"])
    flows = []
    for src in sources:
        for dst in destinations:
            if src.ip == dst.ip:
                continue
            for protocol, port in pairs:
                query_error = None
                try:
                    traces = gateway.reachability(src.ip, dst.ip, src.start, protocol, port)
                except BatfishQueryError as exc:  # never a pass: recorded as unknown with Batfish's reason
                    traces, query_error = [], exc.message
                    port_text = "" if port is None else f"/{port}"
                    notes.append(f"The analysis could not test {src.label} → {dst.label} {protocol}{port_text} "
                                 f"(start {src.start}): {exc.message}")
                flows.append({"src": src.ip, "src_label": src.label, "dst": dst.ip, "dst_label": dst.label,
                              "start": src.start, "protocol": protocol, "port": port,
                              "dispositions": sorted({t["disposition"] for t in traces}), "traces": traces,
                              "query_error": query_error})
    # FLOW: Where a requirement becomes pass / fail / unknown. "Allow" passes only when every tested flow is accepted
    # on every path; "deny" fails as soon as any path gets through. A flow the engine could not answer counts as
    # unknown, never as a pass.
    allow = requirement["expected"] == "allow"
    failed, unknown = [], []
    for flow in flows:
        ds = set(flow["dispositions"])
        if not ds:
            unknown.append(flow)
        elif (allow and ds != {"ACCEPTED"}) or (not allow and ds & SUCCESS):
            failed.append(flow)
    status = "fail" if failed else "unknown" if unknown else "pass"
    blocked_by_policy = None
    # FLOW: A passing "deny" requirement is not always a firewall doing its job: the traffic may simply be
    # undeliverable (no route, port down). This records which of the two it was, and adds a note when it was not a rule.
    if not allow and status == "pass":
        blocked_by_policy = all(set(f["dispositions"]) <= DENIED for f in flows)
        if not blocked_by_policy:
            notes.append("Some forbidden traffic was stopped for another reason than a firewall policy.")
    notes = list(dict.fromkeys(notes))
    result = {"status": status, "coverage": "complete" if exact and not sampled else "sample",
              "disposition": ", ".join(sorted({d for f in flows for d in f["dispositions"]})) or None,
              "flows": flows, "failed_flows": len(failed), "notes": notes, "blocked_by_policy": blocked_by_policy}
    # Traffic that ends at a network device itself: delivery is modelled, management-service acceptance is not.
    addresses = dict(device_ips or {})
    for h in destinations:
        if h.device:
            addresses.setdefault(h.ip, h.device)
    return management.apply_limitation(result, requirement, addresses)
