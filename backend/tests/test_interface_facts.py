"""Interface details for the chat, read from the configuration files and joined with the cabling."""
import json
from pathlib import Path

from app.services.interface_facts import cisco_interfaces, fortios_interfaces, interface_lines

FGT = '''config system interface
    edit "port3"
        set vdom "root"
        set type physical
    next
    edit "vlan30"
        set vdom "root"
        set ip 10.10.30.1 255.255.255.0
        set interface "port3"
        set vlanid 30
        set type vlan
    next
    edit "port9"
        set status down
    next
end
'''
SW = """hostname SW2
!
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 30
!
interface GigabitEthernet0/2
 switchport mode access
 switchport access vlan 40
 shutdown
!
interface GigabitEthernet0/24
 switchport mode trunk
 switchport trunk allowed vlan 30,40
!
end
"""
HOST = "hostname APP-S\n!\ninterface GigabitEthernet0/0\n ip address 10.10.30.10 255.255.255.0\n!\nend\n"


def test_fortios_vlan_subinterfaces_and_shutdown():
    parsed = fortios_interfaces(FGT)
    assert parsed["vlan30"] == {"ip": "10.10.30.1/24", "parent": "port3", "vlan": 30}
    assert parsed["port9"] == {"shutdown": True}


def test_cisco_access_trunk_address_and_shutdown():
    parsed = cisco_interfaces(SW)
    assert parsed["GigabitEthernet0/1"] == {"mode": "access", "access_vlan": 30}
    assert parsed["GigabitEthernet0/2"]["shutdown"] is True
    assert parsed["GigabitEthernet0/24"] == {"mode": "trunk", "trunk_vlans": {"kind": "set", "vlans": [30, 40], "raw": ["30,40"]}}
    assert cisco_interfaces(HOST)["GigabitEthernet0/0"] == {"ip": "10.10.30.10/24"}


def test_lines_join_cabling_switch_vlan_and_gateway(tmp_path: Path):
    root = tmp_path / "package"
    (root / "network" / "configs").mkdir(parents=True)
    (root / "network" / "batfish").mkdir()
    for name, text in {"i-fw": FGT, "sw2": SW, "app-s": HOST}.items():
        (root / "network" / "configs" / f"{name}.cfg").write_text(text)
    edge = lambda a, ai, b, bi: {"node1": {"hostname": a, "interfaceName": ai}, "node2": {"hostname": b, "interfaceName": bi}}
    (root / "network" / "batfish" / "layer1_topology.json").write_text(json.dumps({"edges": [
        edge("app-s", "GigabitEthernet0/0", "sw2", "GigabitEthernet0/1"), edge("sw2", "GigabitEthernet0/24", "i-fw", "port3")]}))

    class Package:
        network_dir = root / "network"
        def __init__(self): self.root = root
        def path(self, rel): return root / rel
        def json_file(self, rel): return json.loads((root / rel).read_text())

    assets = [
        {"id": "app-s", "display_name": "APP-S", "batfish_node": "app-s", "config_file": "network/configs/app-s.cfg",
         "interfaces": ["GigabitEthernet0/0"], "ip": "10.10.30.10", "gateway": "10.10.30.1"},
        {"id": "sw2", "display_name": "SW2", "batfish_node": "sw2", "config_file": "network/configs/sw2.cfg",
         "interfaces": ["GigabitEthernet0/1", "GigabitEthernet0/2", "GigabitEthernet0/24"]},
        {"id": "i-fw", "display_name": "I-FW", "batfish_node": "i-fw", "config_file": "network/configs/i-fw.cfg",
         "interfaces": ["port3", "vlan30"]},
    ]
    lines = interface_lines(Package(), assets)
    assert ("- APP-S GigabitEthernet0/0: 10.10.30.10/24; cabled to SW2 GigabitEthernet0/1 (access port, VLAN 30); "
            "gateway 10.10.30.1 (I-FW vlan30)") in lines
    assert "- SW2 GigabitEthernet0/2: access port, VLAN 40; SHUT DOWN in the configuration; no cable listed in the package" in lines
    assert "- I-FW vlan30: VLAN 30 subinterface on port3; 10.10.30.1/24" in lines   # no misleading "no cable"
    assert "- I-FW port3: cabled to SW2 GigabitEthernet0/24 (trunk, allowed VLANs 30,40)" in lines


# ---------------------------------------------------------------- trunk allowed-VLAN syntax (review, 27 Oct)
import pytest

from app.services.interface_facts import trunk_allowed


def lines(*rest):
    return [f"switchport trunk allowed vlan {r}" for r in rest]


@pytest.mark.parametrize("config,kind,vlans", [
    ([], "all", []),                                        # no list: the Cisco default
    (lines("all"), "all", []),
    (lines("none"), "none", []),                            # NOT "all VLANs"
    (lines("10,20"), "set", [10, 20]),
    (lines("10,20", "add 30"), "set", [10, 20, 30]),        # NOT only VLAN 30
    (lines("10-12", "remove 11"), "set", [10, 12]),
    (lines("none", "add 30"), "set", [30]),
    (lines("10", "remove 10"), "none", []),
    (lines("except 30"), "all_except", [30]),
    (lines("all", "remove 30,40"), "all_except", [30, 40]),
    (lines("except 30,40", "add 40"), "all_except", [30]),
    (lines("add 30"), "all", []),                           # adding to the default 'all' changes nothing
])
def test_trunk_allowed_follows_cisco_semantics_in_order(config, kind, vlans):
    result = trunk_allowed(config)
    assert (result["kind"], result["vlans"]) == (kind, vlans)


@pytest.mark.parametrize("config", [lines("10,abc"), lines("5000"), lines("add"), lines("10 20"), lines("12-10")])
def test_anything_not_understood_is_unsupported_not_guessed(config):
    assert trunk_allowed(config)["kind"] == "unsupported"


def test_chat_wording_for_each_kind():
    text = cisco_interfaces("interface Gi0/1\n switchport mode trunk\n switchport trunk allowed vlan none\n!\n"
                            "interface Gi0/2\n switchport mode trunk\n switchport trunk allowed vlan 10,20\n switchport trunk allowed vlan add 30\n!\n"
                            "interface Gi0/3\n switchport mode trunk\n!\n"
                            "interface Gi0/4\n switchport mode trunk\n switchport trunk allowed vlan 10,zz\n!\nend\n")
    from app.services.interface_facts import _trunk_text
    assert _trunk_text(text["Gi0/1"]["trunk_vlans"]) == "no VLANs allowed"
    assert _trunk_text(text["Gi0/2"]["trunk_vlans"]) == "allowed VLANs 10,20,30"
    assert _trunk_text(text["Gi0/3"]["trunk_vlans"]) == "all VLANs (no allowed list in the configuration: the default)"
    assert _trunk_text(text["Gi0/4"]["trunk_vlans"]).startswith("allowed VLANs could not be read (unsupported syntax: 10,zz)")


def test_simulation_trunk_editor_refuses_syntax_it_cannot_edit_safely():
    from app.services.config_edit import cisco_trunk_add_vlan
    base = "interface Gi0/24\n switchport mode trunk\n{lines}!\nend\n"
    for extra in [" switchport trunk allowed vlan 10,20\n switchport trunk allowed vlan add 30\n",
                  " switchport trunk allowed vlan none\n", " switchport trunk allowed vlan except 30\n"]:
        new, problems = cisco_trunk_add_vlan(base.format(lines=extra), "Gi0/24", 40)
        assert new is None and "does not edit automatically" in problems[0]
    new, problems = cisco_trunk_add_vlan(base.format(lines=" switchport trunk allowed vlan 30\n"), "Gi0/24", 40)
    assert problems == [] and "switchport trunk allowed vlan 30,40" in new   # the plain case still works
