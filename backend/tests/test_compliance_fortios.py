"""FortiOS text parser: line numbers, last-wins settings, unset, VDOM wrappers, nested tables, problems."""
from app.services.compliance.fortios import is_fortios, parse, parse_header

PLAIN = """config system global
    set hostname "EDGE-FW-9"
    set admintimeout 7
    set admintimeout 12
end
config system interface
    edit "wan1"
        set vdom "root"
        set ip 198.51.100.2 255.255.255.0
        set allowaccess ping https
        set type physical
    next
    edit "dmz"
        set vdom "root"
        unset allowaccess
    next
end
config firewall policy
    edit 77
        set srcintf "dmz"
        set action deny
        set service "ALL"
    next
end
"""

VDOM_MODE = """#config-version=FGT61E-7.2.6-FW-build1575-230509:opmode=0:vdom=1:user=admin
#conf_file_ver=3001
config vdom
edit root
next
end
config global
config system global
    set hostname "HQ-FG"
    set strong-crypto enable
end
config system interface
    edit "port9"
        set vdom "root"
        set allowaccess ssh
        config ipv6
            set ip6-allowaccess ping
        end
    next
end
end
config vdom
edit root
config firewall policy
    edit 3
        set service "HTTPS"
    next
end
next
end
"""


def test_settings_keep_line_numbers_and_the_last_occurrence_wins():
    config = parse(PLAIN)
    body = config.find("system global")[0].body
    assert body.settings["hostname"].values == ["EDGE-FW-9"] and body.settings["hostname"].line == 2
    assert body.settings["admintimeout"].values == ["12"] and body.settings["admintimeout"].line == 4
    assert body.repeated["admintimeout"] == [3, 4]
    assert [(s.path, s.line, s.end_line) for s in config.sections] == [
        ("system global", 1, 5), ("system interface", 6, 17), ("firewall policy", 18, 24)]
    assert config.problems == []


def test_edits_unset_and_quoted_values():
    section = parse(PLAIN).find("system interface")[0]
    assert section.edit_order == ["wan1", "dmz"]
    wan1 = section.edits["wan1"]
    assert wan1.settings["allowaccess"].values == ["ping", "https"] and wan1.settings["allowaccess"].line == 10
    assert wan1.settings["ip"].values == ["198.51.100.2", "255.255.255.0"]
    dmz = section.edits["dmz"]
    assert dmz.settings["allowaccess"].unset is True and dmz.settings["allowaccess"].values == []
    policy = parse(PLAIN).find("firewall policy")[0].edits["77"]
    assert policy.settings["service"].values == ["ALL"] and policy.line == 19 and policy.end_line == 23


def test_vdom_mode_scopes_sections_and_keeps_nested_tables_out_of_the_block():
    config = parse(VDOM_MODE)
    assert [(s.path, s.scope) for s in config.sections] == [
        ("system global", "global"), ("system interface", "global"), ("firewall policy", "root")]
    assert config.find("system global") == []                       # plain scope has nothing
    assert config.find("system global", scope="global")[0].body.settings["strong-crypto"].values == ["enable"]
    port9 = config.find("system interface", scope="global")[0].edits["port9"]
    assert port9.settings["allowaccess"].values == ["ssh"] and "ip6-allowaccess" not in port9.settings
    assert [c.path for c in port9.children] == ["ipv6"]
    assert config.find("firewall policy", any_scope=True)[0].edits["3"].settings["service"].values == ["HTTPS"]
    assert config.scopes() == ["global", "root"] and config.problems == []


def test_header_is_read_with_its_line_and_absent_headers_are_none():
    header = parse_header(VDOM_MODE)
    assert header == {"model": "FGT61E", "version": "7.2.6", "build": "1575", "line": 1,
                      "text": "#config-version=FGT61E-7.2.6-FW-build1575-230509:opmode=0:vdom=1:user=admin"}
    assert parse_header(PLAIN) is None
    assert parse_header("# just a comment\n#config-version=FG100F-7.4.5-FW-build2702-241003:opmode=0\n")["line"] == 2


def test_malformed_text_is_reported_not_guessed():
    config = parse("config system global\n    set hostname \"X\"\nnext\nset stray 1\nconfig firewall policy\n    edit 1\n")
    problems = {(p["line"], p["problem"]) for p in config.problems}
    assert (3, "next without edit") in problems
    assert (1, "section not closed") in problems and (6, "edit not closed") in problems
    assert config.find("system global")[0].body.settings["hostname"].values == ["X"]


def test_is_fortios_recognises_exports_and_rejects_ios():
    assert is_fortios(PLAIN) and is_fortios(VDOM_MODE)
    assert not is_fortios("hostname R1\n!\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n")
