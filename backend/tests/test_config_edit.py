"""Config edits change exactly what was asked, refuse anything that doesn't match, keep line endings."""
from app.services import config_edit as ce

FGT = '''config system global
    set hostname "I-FW"
end
config system interface
    edit "port1"
        set vdom "root"
    next
    edit "port2"
        set vdom "root"
    next
end
config firewall address
    edit "IT-PC"
        set subnet 10.10.10.10 255.255.255.255
    next
    edit "IT-NET"
        set subnet 10.10.10.0 255.255.255.0
    next
end
config firewall policy
    edit 5
        set name "allow-all"
        set action accept
    next
    edit 40
        set name "allow-app-db"
        set srcaddr "APP-S"
        set action deny
    next
    edit 50
        set srcaddr "IT-NET"
        set action accept
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 10.0.0.1
        set device "port1"
    next
end
'''
IOS = '''hostname SW2
!
interface GigabitEthernet0/2
 switchport mode access
 switchport access vlan 40
 shutdown
!
interface GigabitEthernet0/24
 switchport trunk encapsulation dot1q
 switchport mode trunk
 switchport trunk allowed vlan 30
 no shutdown
!
ip route 0.0.0.0 0.0.0.0 10.0.0.5
!
end
'''


def changed_lines(old, new):
    return [line for line in new.splitlines() if line not in old.splitlines()]


def test_set_action_changes_only_that_policy():
    new, problems = ce.fortios_policy_change(FGT, "set_action", "40", action="accept")
    assert problems == [] and changed_lines(FGT, new) == []  # same line text exists elsewhere (policy 5/50)
    assert new.count("set action accept") == FGT.count("set action accept") + 1
    assert "set action deny" not in new


def test_set_source_needs_existing_objects():
    new, problems = ce.fortios_policy_change(FGT, "set_source", "50", srcaddr=["IT-PC"])
    assert problems == [] and 'set srcaddr "IT-PC"' in new.split("edit 50")[1]
    _, problems = ce.fortios_policy_change(FGT, "set_source", "50", srcaddr=["GHOST"])
    assert "not defined" in problems[0]


def test_delete_policy_removes_the_whole_block():
    new, problems = ce.fortios_policy_change(FGT, "delete_policy", "5")
    assert problems == [] and "allow-all" not in new and "edit 40" in new


def test_unknown_policy_and_no_op_are_refused():
    assert "does not exist" in ce.fortios_policy_change(FGT, "set_action", "99", action="accept")[1][0]
    assert "would do nothing" in ce.fortios_policy_change(FGT, "set_action", "50", action="accept")[1][0]


def test_fortios_static_route_is_added_with_next_id():
    new, problems = ce.fortios_add_static_route(FGT, "10.10.30.0/24", "10.0.0.6", "port2")
    assert problems == [] and "    edit 2\n        set dst 10.10.30.0 255.255.255.0\n        set gateway 10.0.0.6\n        set device \"port2\"\n    next\nend" in new
    assert "already exists" in ce.fortios_add_static_route(new, "10.10.30.0/24", "10.0.0.6", "port2")[1][0]
    assert "does not exist" in ce.fortios_add_static_route(FGT, "10.10.30.0/24", "10.0.0.6", "port9")[1][0]


def test_no_shutdown_and_its_refusals():
    new, problems = ce.cisco_no_shutdown(IOS, "GigabitEthernet0/2")
    assert problems == [] and changed_lines(IOS, new) == [] and new.count(" no shutdown") == 2
    assert "not shut down" in ce.cisco_no_shutdown(new, "GigabitEthernet0/2")[1][0]
    assert "does not exist" in ce.cisco_no_shutdown(IOS, "GigabitEthernet0/9")[1][0]


def test_trunk_vlan_is_added_and_refusals():
    new, problems = ce.cisco_trunk_add_vlan(IOS, "GigabitEthernet0/24", 40)
    assert problems == [] and " switchport trunk allowed vlan 30,40" in new
    assert "already allowed" in ce.cisco_trunk_add_vlan(new, "GigabitEthernet0/24", 40)[1][0]
    assert "not a trunk" in ce.cisco_trunk_add_vlan(IOS, "GigabitEthernet0/2", 40)[1][0]


def test_cisco_route_goes_after_existing_routes():
    new, problems = ce.cisco_add_static_route(IOS, "10.10.30.0/24", "10.0.0.6")
    assert problems == [] and "ip route 0.0.0.0 0.0.0.0 10.0.0.5\nip route 10.10.30.0 255.255.255.0 10.0.0.6\n" in new


def test_windows_line_endings_are_preserved():
    crlf = IOS.replace("\n", "\r\n")
    new, problems = ce.cisco_no_shutdown(crlf, "GigabitEthernet0/2")
    assert problems == [] and "\r\n" in new and "\n" not in new.replace("\r\n", "")
