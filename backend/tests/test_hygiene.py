"""Broad rules are found from the configs themselves."""
from app.services.hygiene import broad_cisco_lines, broad_fortios_policies, hygiene_findings

CONFIG = '''config system global
    set hostname "I-FW"
end
config firewall address
    edit "all"
        set subnet 0.0.0.0 0.0.0.0
    next
    edit "IT-NET"
        set subnet 10.10.10.0 255.255.255.0
    next
end
config firewall service custom
    edit "ALL"
        set protocol IP
        set protocol-number 0
    next
    edit "SSH_22"
        set tcp-portrange 22
    next
    edit "TCP_ONLY"
        set protocol IP
        set protocol-number 6
    next
end
config firewall policy
    edit 5
        set name "allow-all-test"
        set srcintf "vlan10" "vlan20"
        set dstintf "vlan30" "vlan40"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set schedule "always"
    next
    edit 50
        set name "it-ssh"
        set srcintf "vlan10"
        set dstintf "vlan30"
        set srcaddr "IT-NET"
        set dstaddr "all"
        set action accept
        set service "SSH_22"
    next
    edit 60
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "TCP_ONLY"
    next
    edit 70
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set status disable
    next
    edit 80
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set service "ALL"
    next
end
'''


def test_only_the_accept_everything_policy_is_broad():
    [p] = broad_fortios_policies(CONFIG)
    assert p["policy_id"] == "5" and p["name"] == "allow-all-test"
    assert p["srcintf"] == ["vlan10", "vlan20"]


def test_finding_names_policy_and_interfaces():
    [f] = hygiene_findings({"i-fw": CONFIG})
    assert f["type"] == "broad_rule" and f["grouping_key"] == "i-fw:policy:5"
    assert f["summary"].startswith("Policy 5 (allow-all-test) on I-FW accepts any source, any destination and any service")


def test_undefined_objects_are_not_assumed_broad():
    text = CONFIG.replace('    edit "all"\n        set subnet 0.0.0.0 0.0.0.0\n    next\n', "")
    assert broad_fortios_policies(text) == []


def test_cisco_permit_any_any():
    text = "ip access-list extended OUT\n 10 permit tcp host 1.1.1.1 any eq 22\n 20 permit ip any any\n"
    assert broad_cisco_lines(text) == ["20 permit ip any any"]
