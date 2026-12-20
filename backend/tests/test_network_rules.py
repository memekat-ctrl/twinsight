"""Missing route, port shutdown and missing VLAN fire only when their facts are present."""
from app.services.diagnosis import diagnose
from app.services.network_facts import NetworkFacts, parse_vlans
from tests.fakes import ScriptedBatfish, firewall_trace, step

ASSETS = [{"id": "db-s", "display_name": "DB-S", "batfish_node": "db-s", "ip": "10.10.40.10",
           "interfaces": ["GigabitEthernet0/0"]},
          {"id": "app-s", "display_name": "APP-S", "batfish_node": "app-s", "ip": "10.10.30.10",
           "interfaces": ["GigabitEthernet0/0"]}]
CABLING = [{"node1": {"hostname": "sw2", "interfaceName": "GigabitEthernet0/2"},
            "node2": {"hostname": "db-s", "interfaceName": "GigabitEthernet0/0"}},
           {"node1": {"hostname": "sw2", "interfaceName": "GigabitEthernet0/24"},
            "node2": {"hostname": "i-fw", "interfaceName": "port3"}}]


def interfaces(admin_up=True, allowed="30,40"):
    return [{"Interface": "i-fw[vlan40]", "Primary_Address": "10.10.40.1/24", "All_Prefixes": ["10.10.40.1/24"],
             "Encapsulation_VLAN": 40.0, "Admin_Up": True},
            {"Interface": "i-fw[vlan30]", "Primary_Address": "10.10.30.1/24", "All_Prefixes": ["10.10.30.1/24"],
             "Encapsulation_VLAN": 30.0, "Admin_Up": True},
            {"Interface": "sw2[GigabitEthernet0/2]", "Switchport_Mode": "ACCESS", "Access_VLAN": 40.0,
             "Admin_Up": admin_up, "Active": admin_up},
            {"Interface": "sw2[GigabitEthernet0/24]", "Switchport_Mode": "TRUNK", "Allowed_VLANs": allowed,
             "Admin_Up": True},
            {"Interface": "db-s[GigabitEthernet0/0]", "Primary_Address": "10.10.40.10/24", "Admin_Up": True}]


def unreachable_at_vlan40():
    return {"disposition": "NEIGHBOR_UNREACHABLE", "text": "",
            "hops": [{"node": "app-s", "steps": [step("ORIGINATED"), step("TRANSMITTED", output_interface="Gi0/0")]},
                     {"node": "i-fw", "steps": [step("RECEIVED", input_interface="vlan30"),
                                                step("FORWARDED", output_interface="vlan40"),
                                                step("PERMITTED", filter="interface~vlan40~OUTGOING_FILTER",
                                                     filter_type="EGRESS_FILTER"),
                                                step("TRANSMITTED", output_interface="vlan40")]}]}


def failing(trace, src="10.10.30.10", dst="10.10.40.10", port=1433):
    return {"status": "fail", "flows": [{"src": src, "dst": dst, "src_label": "APP-S", "dst_label": "DB-S",
                                         "start": "app-s", "protocol": "TCP", "port": port,
                                         "dispositions": [trace["disposition"]], "traces": [trace]}]}


def facts(admin_up=True, allowed="30,40", routes=(), links=()):
    return NetworkFacts(interfaces(admin_up, allowed), list(links), list(routes), CABLING, ASSETS)


def test_vlan_list_parsing():
    assert parse_vlans("10,20") == {10, 20} and parse_vlans("1-3,7") == {1, 2, 3, 7} and parse_vlans(None) == set()


def test_missing_vlan_needs_all_three_facts():
    [f] = diagnose(ScriptedBatfish(None), {"REQ-05": failing(unreachable_at_vlan40())}, {"REQ-05": "allow"},
                   facts(allowed="30"))
    assert f["type"] == "missing_vlan" and "VLAN 40 is missing from the SW2 ↔ I-FW trunk" in f["summary"]
    assert "sw2 GigabitEthernet0/24 allows 30" in f["summary"]


def test_trunk_carrying_the_vlan_is_not_blamed():
    [f] = diagnose(ScriptedBatfish(None), {"REQ-05": failing(unreachable_at_vlan40())}, {"REQ-05": "allow"},
                   facts(allowed="30,40"))
    assert f["type"] == "connectivity_failure"  # symptom only: facts do not support a cause


def test_port_shutdown_is_found_before_vlan_rules():
    [f] = diagnose(ScriptedBatfish(None), {"REQ-05": failing(unreachable_at_vlan40())}, {"REQ-05": "allow"},
                   facts(admin_up=False))
    assert f["type"] == "port_shutdown" and "SW2 GigabitEthernet0/2" in f["summary"]
    assert "shut down in the configuration" in f["summary"]


def s4_trace():
    return firewall_trace("DENIED_OUT", node="p-fw", in_if="port3", out_if="port1",
                          routes=["static (Network: 0.0.0.0/0, Next Hop: ip 10.0.0.1)"])


S4_LINKS = [{"Interface": "p-fw[port2]", "Remote_Interface": "i-fw[port1]", "Remote_IPs": ["10.0.0.6"]},
            {"Interface": "p-fw[port1]", "Remote_Interface": "rt1[GigabitEthernet0/1]", "Remote_IPs": ["10.0.0.1"]}]


def test_missing_route_names_network_and_next_hop():
    routes = [{"Node": "p-fw", "Network": "0.0.0.0/0"}, {"Node": "p-fw", "Network": "10.10.10.0/24"}]
    [f] = diagnose(ScriptedBatfish(None), {"REQ-04": failing(s4_trace(), src="10.10.50.10", dst="10.10.30.10", port=8443)},
                   {"REQ-04": "allow"}, facts(routes=routes, links=S4_LINKS))
    assert f["type"] == "missing_route"
    assert "P-FW has no route to 10.10.30.0/24" in f["summary"]
    assert "Restore a route to 10.10.30.0/24 via 10.0.0.6" in f["summary"]


def test_existing_specific_route_means_no_missing_route_claim():
    routes = [{"Node": "p-fw", "Network": "0.0.0.0/0"}, {"Node": "p-fw", "Network": "10.10.30.0/24"}]
    [f] = diagnose(ScriptedBatfish(None), {"REQ-04": failing(s4_trace(), src="10.10.50.10", dst="10.10.30.10", port=8443)},
                   {"REQ-04": "allow"}, facts(routes=routes, links=S4_LINKS))
    assert f["type"] == "no_policy_permits"
