"""Diagnosis of unreached next hops and NO_ROUTE, from evidence only (GulfTech S1/S3/S5 shapes and renamed equivalents).

Facts are built the way analysis.py builds them (Batfish-shaped rows), so a rule can only use what a run has.
"""
import pytest

from app.services.batfish_gateway import trace_to_dict
from app.services.diagnosis import diagnose
from app.services.network_facts import NetworkFacts
from tests.fakes import ScriptedBatfish, step

# ------------------------------------------------------------------ a small branch network, parametrised by names
NAMES = [
    # branch router, lan iface, gateway ip, lan net, far router, far link ip, branch pc ip, far pc ip
    dict(gw="doha", lan="Ethernet0/2", gw_ip="192.168.90.1", net="192.168.90.0/24", far="riyadh",
         gw_wan="192.168.30.18", far_wan="192.168.30.17", pc="192.168.90.3", far_pc="192.168.80.3", sw="r29"),
    dict(gw="br-qatar-rt1", lan="GigabitEthernet0/0/2", gw_ip="10.44.9.1", net="10.44.9.0/24", far="br-ksa-rt7",
         gw_wan="10.200.0.18", far_wan="10.200.0.17", pc="10.44.9.30", far_pc="10.44.8.30", sw="br-qatar-asw2"),
]


def iface(node, name, addr=None, admin_up=True, active=None):
    return {"Interface": f"{node}[{name}]", "Admin_Up": admin_up, "Active": admin_up if active is None else active,
            "Primary_Address": addr, "All_Prefixes": [addr] if addr else []}


def route(node, network, next_hop):
    return {"Node": node, "VRF": "default", "Network": network, "Next_Hop": next_hop, "Protocol": "static"}


def facts_for(n, *, lan_up: bool, far_has_route: bool, gw_has_connected: bool | None = None):
    """gw router with a LAN interface (up or shut), the far router with or without a route to the LAN."""
    if gw_has_connected is None:
        gw_has_connected = lan_up
    rows = [iface("pc", "GigabitEthernet0/0", n["pc"] + "/24"), iface("far-pc", "GigabitEthernet0/0", n["far_pc"] + "/24"),
            iface(n["gw"], n["lan"], n["gw_ip"] + "/24", admin_up=lan_up),
            iface(n["gw"], "Ethernet0/0", n["gw_wan"] + "/30"), iface(n["far"], "Ethernet0/0", n["far_wan"] + "/30"),
            iface(n["far"], "Ethernet0/2", n["far_pc"].rsplit(".", 1)[0] + ".1/24")]
    layer3 = [{"Interface": f"{n['far']}[Ethernet0/0]", "IPs": [n["far_wan"]],
               "Remote_Interface": f"{n['gw']}[Ethernet0/0]", "Remote_IPs": [n["gw_wan"]]},
              {"Interface": f"{n['gw']}[Ethernet0/0]", "IPs": [n["gw_wan"]],
               "Remote_Interface": f"{n['far']}[Ethernet0/0]", "Remote_IPs": [n["far_wan"]]}]
    routes = [route(n["far"], n["far_pc"].rsplit(".", 1)[0] + ".0/24", "connected"),
              route("pc", n["net"], "connected"), route("far-pc", n["far_pc"].rsplit(".", 1)[0] + ".0/24", "connected")]
    if far_has_route:
        routes.append(route(n["far"], n["net"], f"ip {n['gw_wan']}"))
    if gw_has_connected:
        routes.append(route(n["gw"], n["net"], f"interface {n['lan']}"))
    assets = [{"id": "pc", "batfish_node": "pc", "ip": n["pc"], "interfaces": ["GigabitEthernet0/0"]},
              {"id": "far-pc", "batfish_node": "far-pc", "ip": n["far_pc"], "interfaces": ["GigabitEthernet0/0"]}]
    cables = [{"node1": {"hostname": "pc", "interfaceName": "GigabitEthernet0/0"},
               "node2": {"hostname": n["sw"], "interfaceName": "Ethernet0/1"}}]
    return NetworkFacts(rows, layer3, routes, cables, assets)


def outbound_trace(n, disposition="INSUFFICIENT_INFO"):
    """branch PC -> far PC: stops leaving the PC because the gateway address cannot be reached."""
    return {"disposition": disposition, "text": "",
            "hops": [{"node": "pc", "steps": [step("ORIGINATED"),
                                              step("FORWARDED", output_interface="GigabitEthernet0/0", next_hop=n["gw_ip"],
                                                   routes=[f"static (Network: 0.0.0.0/0, Next Hop: ip {n['gw_ip']})"]),
                                              step("TRANSMITTED", output_interface="GigabitEthernet0/0"),
                                              step(disposition, output_interface="GigabitEthernet0/0", next_hop=n["gw_ip"])]}]}


def inbound_trace(n):
    """far PC -> branch PC: NO_ROUTE at the far router."""
    return {"disposition": "NO_ROUTE", "text": "",
            "hops": [{"node": "far-pc", "steps": [step("ORIGINATED"), step("TRANSMITTED", output_interface="GigabitEthernet0/0")]},
                     {"node": n["far"], "steps": [step("RECEIVED", input_interface="Ethernet0/2"), step("NO_ROUTE")]}]}


def flow(trace, src, dst, start):
    return {"src": src, "dst": dst, "src_label": start.upper(), "dst_label": "PC", "start": start,
            "protocol": "ICMP", "port": None, "dispositions": [trace["disposition"]], "traces": [trace]}


def run(facts, results):
    return diagnose(ScriptedBatfish(None), results, {code: "allow" for code in results}, facts)


@pytest.mark.parametrize(("alternate", "expected"), [
    ("20,30,40,99", "missing_vlan"),
    ("10,20,30,40,99", "connectivity_failure"),
    (None, "connectivity_failure"),
])
def test_gulftech_source_vlan_gap_requires_evidence_on_both_uplinks(alternate, expected):
    pc_ip = "172.16.10.3"
    gateway_ip = "172.16.10.4"
    pc = "GigabitEthernet0/0"
    rows = [
        iface("pc1", pc, pc_ip + "/24"),
        iface("dist-sw-01", "Vlan10", gateway_ip + "/24"),
        {**iface("acc-sw-hr", "Ethernet0/2"), "Switchport_Mode": "ACCESS", "Access_VLAN": 10},
        {**iface("acc-sw-hr", "Ethernet0/0"), "Switchport_Mode": "TRUNK", "Allowed_VLANs": "20,30,40,99"},
        {**iface("acc-sw-hr", "Ethernet0/1"), "Switchport_Mode": "TRUNK", "Allowed_VLANs": alternate},
        {**iface("dist-sw-01", "Ethernet0/3"), "Switchport_Mode": "TRUNK", "Allowed_VLANs": "10,20,30,40,99"},
    ]
    cables = [
        {"node1": {"hostname": a, "interfaceName": x}, "node2": {"hostname": b, "interfaceName": y}}
        for a, x, b, y in [
            ("pc1", pc, "acc-sw-hr", "Ethernet0/2"),
            ("acc-sw-hr", "Ethernet0/0", "dist-sw-01", "Ethernet0/3"),
            ("acc-sw-hr", "Ethernet0/1", "dist-sw-02", "Ethernet1/2"),
        ]
    ]
    facts = NetworkFacts(rows, [], [], cables, [{"batfish_node": "pc1", "ip": pc_ip, "interfaces": [pc]}])
    trace = {"disposition": "INSUFFICIENT_INFO", "text": "", "hops": [{"node": "pc1", "steps": [
        step("ORIGINATED"), step("FORWARDED", output_interface=pc, next_hop=gateway_ip),
        step("INSUFFICIENT_INFO", output_interface=pc, next_hop=gateway_ip),
    ]}]}
    traffic = {**flow(trace, pc_ip, "192.168.50.4", "pc1"), "dst_label": "web", "protocol": "TCP", "port": 443}
    [finding] = run(facts, {"GT-REQ-07": {"status": "fail", "flows": [traffic]}})
    assert finding["type"] == expected
    if expected == "missing_vlan":
        assert finding["node"] == "acc-sw-hr"
        vlan = finding["evidence"]["missing_vlan"]
        assert vlan["vlan"] == 10
        assert vlan["switch_port"] == ["acc-sw-hr", "Ethernet0/2"]
        assert vlan["gateway_interface"] == "Vlan10"
        assert set(vlan["trunks"]) == {"acc-sw-hr Ethernet0/0", "acc-sw-hr Ethernet0/1"}
        assert vlan["gateway_uplinks"] == ["Ethernet0/0"]


# ------------------------------------------------------------------ S1 / S5 shape: LAN interface shut (advertisement masked)
@pytest.mark.parametrize("n", NAMES, ids=["demo", "renamed"])
def test_shut_gateway_interface_is_diagnosed_from_the_unreached_next_hop(n):
    facts = facts_for(n, lan_up=False, far_has_route=False)
    results = {"GT-REQ-02": {"status": "fail", "flows": [flow(outbound_trace(n), n["pc"], n["far_pc"], "pc")]}}
    [f] = run(facts, results)
    assert f["type"] == "port_shutdown"
    assert f["grouping_key"] == f"{n['gw']}:shutdown:{n['lan']}"
    shut = f["evidence"]["shutdown_interface"]
    assert (shut["node"], shut["interface"], shut["admin_up"], shut["address"]) == (n["gw"], n["lan"], False, n["gw_ip"])
    assert f"{n['gw'].upper()} {n['lan']}" in f["summary"] and "shut down" in f["summary"]
    assert f["evidence"]["exit_point"] == {"node": "pc", "output_interface": "GigabitEthernet0/0", "next_hop": n["gw_ip"]}


@pytest.mark.parametrize("n", NAMES, ids=["demo", "renamed"])
def test_no_route_while_the_gateway_is_shut_reports_the_route_as_confirmed_and_the_shutdown_as_possible_cause(n):
    facts = facts_for(n, lan_up=False, far_has_route=False)
    results = {"GT-REQ-01": {"status": "fail", "flows": [flow(inbound_trace(n), n["far_pc"], n["pc"], "far-pc")]}}
    [f] = run(facts, results)
    assert f["type"] == "missing_route" and f["grouping_key"] == f"{n['far']}:route:{n['net']}"
    m = f["evidence"]["missing_route"]
    assert m["basis"] == "no_route" and m["used_interface"] is None and m["network"] == n["net"]
    assert m["upstream_state"] == "gateway_down" and m["owner"]["node"] == n["gw"] and m["owner"]["admin_up"] is False
    assert "confirmed from its route table" in f["summary"]
    assert "Possible upstream cause, not confirmed" in f["summary"] and "shut down" in f["summary"]
    assert "cannot be determined" in f["summary"]          # whether the route is learned once the interface is up
    assert "advertis" not in f["summary"].split("Possible upstream cause")[0]   # never asserted as the cause
    assert "no connected route" in f["summary"] and "would be dropped there even if" in f["summary"]
    assert "anywhere" not in f["summary"]                   # a static route elsewhere CAN exist; it just would not help
    assert "static route" not in f["summary"].lower()      # no repair hint while the gateway is shut: it would not restore delivery
    assert "Bringing that interface up comes first" in f["summary"]


# ------------------------------------------------------------------ S3 shape: interface up, far router still has no route
@pytest.mark.parametrize("n", NAMES, ids=["demo", "renamed"])
def test_no_route_with_the_gateway_up_points_at_the_routing_exchange_without_naming_a_protocol_fault(n):
    facts = facts_for(n, lan_up=True, far_has_route=False)
    results = {"GT-REQ-01": {"status": "fail", "flows": [flow(inbound_trace(n), n["far_pc"], n["pc"], "far-pc")]}}
    [f] = run(facts, results)
    assert f["type"] == "missing_route"
    m = f["evidence"]["missing_route"]
    assert m["upstream_state"] == "not_learned" and m["owner_has_connected_route"] is True
    assert "has " + n["net"] + " connected" in f["summary"] and "does not carry it" in f["summary"]
    assert "not advertised, filtered, or a routing construct the analysis does not model" in f["summary"]
    assert f"via {n['gw_wan']}" in f["summary"] and "would restore this flow only" in f["summary"]   # the hint belongs here


# ------------------------------------------------------------------ after a simulated no_shutdown on the gateway (S5 -> only S3 left)
@pytest.mark.parametrize("n", NAMES, ids=["demo", "renamed"])
def test_after_no_shutdown_only_the_routing_failure_remains(n):
    before = facts_for(n, lan_up=False, far_has_route=False)
    both = {"GT-REQ-01": {"status": "fail", "flows": [flow(inbound_trace(n), n["far_pc"], n["pc"], "far-pc")]},
            "GT-REQ-02": {"status": "fail", "flows": [flow(outbound_trace(n), n["pc"], n["far_pc"], "pc")]}}
    types_before = sorted(f["type"] for f in run(before, both))
    assert types_before == ["missing_route", "port_shutdown"]
    after = facts_for(n, lan_up=True, far_has_route=False)
    accepted = {"disposition": "ACCEPTED", "text": "", "hops": [{"node": "pc", "steps": [step("ORIGINATED")]},
                                                                {"node": "far-pc", "steps": [step("ACCEPTED")]}]}
    repaired = {"GT-REQ-01": both["GT-REQ-01"],
                "GT-REQ-02": {"status": "pass", "flows": [flow(accepted, n["pc"], n["far_pc"], "pc")]}}
    found = run(after, repaired)
    assert [f["type"] for f in found] == ["missing_route"]
    assert found[0]["evidence"]["missing_route"]["upstream_state"] == "not_learned"   # masking lifted: the real remainder shows


# ------------------------------------------------------------------ negatives: the generic finding stays when the cause is not established
@pytest.mark.parametrize("n", NAMES, ids=["demo", "renamed"])
def test_unreached_next_hop_on_an_up_interface_stays_generic_with_the_evidence_noted(n):
    facts = facts_for(n, lan_up=True, far_has_route=True)
    results = {"GT-REQ-02": {"status": "fail", "flows": [flow(outbound_trace(n), n["pc"], n["far_pc"], "pc")]}}
    [f] = run(facts, results)
    assert f["type"] == "connectivity_failure"
    assert "not diagnosed yet" in f["summary"]
    assert f"{n['gw'].upper()} {n['lan']}, which is up" in f["summary"] and "check the cabling" in f["summary"]
    assert f["evidence"]["next_hop"]["owner"]["node"] == n["gw"]


def test_unreached_next_hop_configured_nowhere_stays_generic():
    n = NAMES[0]
    facts = facts_for(n, lan_up=True, far_has_route=True)
    trace = outbound_trace(n)
    for s in trace["hops"][0]["steps"]:
        if s["next_hop"]:
            s["next_hop"] = "192.168.90.254"
    [f] = run(facts, {"GT-REQ-02": {"status": "fail", "flows": [flow(trace, n["pc"], n["far_pc"], "pc")]}})
    assert f["type"] == "connectivity_failure"
    assert "192.168.90.254 is not an address of any analysed interface" in f["summary"]


def test_no_route_contradicted_by_the_route_table_stays_generic():
    n = NAMES[0]
    facts = facts_for(n, lan_up=True, far_has_route=True)   # the table HAS a route: the trace is not trusted over it
    [f] = run(facts, {"GT-REQ-01": {"status": "fail", "flows": [flow(inbound_trace(n), n["far_pc"], n["pc"], "far-pc")]}})
    assert f["type"] == "connectivity_failure" and "NO_ROUTE at RIYADH" in f["summary"]


def test_no_route_to_a_network_nobody_owns_stays_generic():
    n = NAMES[0]
    facts = facts_for(n, lan_up=True, far_has_route=False)
    trace = inbound_trace(n)
    [f] = run(facts, {"GT-REQ-01": {"status": "fail", "flows": [flow(trace, n["far_pc"], "172.31.200.9", "far-pc")]}})
    assert f["type"] == "connectivity_failure" and "not diagnosed yet" in f["summary"]


def test_no_route_without_the_next_hop_detail_still_needs_only_the_route_table():
    """Older stored traces have no next_hop field; NO_ROUTE diagnosis does not depend on it."""
    n = NAMES[0]
    facts = facts_for(n, lan_up=False, far_has_route=False)
    trace = inbound_trace(n)
    for hop in trace["hops"]:
        for s in hop["steps"]:
            s.pop("next_hop", None)
    [f] = run(facts, {"GT-REQ-01": {"status": "fail", "flows": [flow(trace, n["far_pc"], n["pc"], "far-pc")]}})
    assert f["type"] == "missing_route"


@pytest.mark.parametrize("n", NAMES, ids=["demo", "renamed"])
def test_the_hosts_own_interface_is_never_the_route_owner(n):
    """The PC shares the subnet (and sorts before the router by name); its connected route is not routing evidence."""
    facts = facts_for(n, lan_up=False, far_has_route=False)
    owners = facts.network_owners(n["pc"], exclude_node=n["far"])
    assert [o["node"] for o in owners] == [n["gw"]]
    [f] = run(facts, {"GT-REQ-01": {"status": "fail", "flows": [flow(inbound_trace(n), n["far_pc"], n["pc"], "far-pc")]}})
    m = f["evidence"]["missing_route"]
    assert m["owner"]["node"] == n["gw"] and m["upstream_state"] == "gateway_down"
    assert "PC" not in f["summary"].split("Possible upstream cause")[1].upper().replace("PC1", "").replace("D-PC", "D-PC")
    assert "D-PC has" not in f["summary"] and f"{n['gw'].upper()} {n['lan']}" in f["summary"]


def test_redundant_gateways_need_only_one_up():
    n = NAMES[0]
    facts = facts_for(n, lan_up=False, far_has_route=False)
    facts.interfaces[("doha-b", "Ethernet0/2")] = iface("doha-b", "Ethernet0/2", "192.168.90.2/24")
    facts.routes.append(route("doha-b", n["net"], "interface Ethernet0/2"))
    [f] = run(facts, {"GT-REQ-01": {"status": "fail", "flows": [flow(inbound_trace(n), n["far_pc"], n["pc"], "far-pc")]}})
    m = f["evidence"]["missing_route"]
    assert m["upstream_state"] == "not_learned" and m["owner"]["node"] == "doha-b"
    assert {o["node"] for o in m["owners"]} == {"doha", "doha-b"}


def test_shut_gateway_rule_needs_the_next_hop_detail():
    """Without the resolved next hop there is no evidence linking the stop to the shut interface: stay generic."""
    n = NAMES[0]
    facts = facts_for(n, lan_up=False, far_has_route=False)
    trace = outbound_trace(n)
    for s in trace["hops"][0]["steps"]:
        s["next_hop"] = None
    [f] = run(facts, {"GT-REQ-02": {"status": "fail", "flows": [flow(trace, n["pc"], n["far_pc"], "pc")]}})
    assert f["type"] == "connectivity_failure"


# ------------------------------------------------------------------ the gateway keeps the resolved next hop
def test_trace_to_dict_keeps_the_resolved_next_hop():
    class Detail:
        def __init__(self, **kw): self.__dict__.update(kw)
    class Step:
        def __init__(self, action, detail): self.action, self.detail = action, detail
    class Hop:
        def __init__(self, node, steps): self.node, self.steps = node, steps
    class Trace:
        disposition = "INSUFFICIENT_INFO"
        hops = [Hop("ips", [Step("FORWARDED", Detail(outputInterface="Ethernet0/2", resolvedNexthopIp="10.0.0.1", routes=["static"])),
                            Step("INSUFFICIENT_INFO", Detail(outputInterface="Ethernet0/2", resolvedNexthopIp="10.0.0.1"))])]
        def __str__(self): return "INSUFFICIENT_INFO"
    d = trace_to_dict(Trace())
    assert [s["next_hop"] for s in d["hops"][0]["steps"]] == ["10.0.0.1", "10.0.0.1"]
    assert d["hops"][0]["steps"][0]["routes"] == ["static"]
