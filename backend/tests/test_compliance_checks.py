"""The six checks, device scoping and the catalogue, on renamed devices and values that are not the demo's.

Absent settings are Unknown, never defaults. Stricter-than-stated values and undefined bands are Unknown
with their exact reason. The literal benchmark reading is applied (3.2 counts deny and disabled policies)."""
import pytest

from app.services.compliance import catalog
from app.services.compliance.checks import run_check
from app.services.compliance.fortios import parse
from app.services.compliance.runner import assess_device, device_scope, is_endpoint_standin
from app.services.compliance.wording import correction_text, reason_text

PROFILE = catalog.get_profile(None)
CRITERIA = PROFILE["criteria"]


def check(rec: str, text: str):
    return run_check(rec, parse(text), CRITERIA[rec])


def globals_block(*lines: str) -> str:
    return "config system global\n    set hostname \"BR-FGT-02\"\n" + "".join(f"    {l}\n" for l in lines) + "end\n"


# ---------------------------------------------------------------- 2.1.7
@pytest.mark.parametrize("cfg,image,verdict,code", [
    ("disable", "disable", "pass", "value_as_required"),
    ("enable", "disable", "fail", "value_not_required"),
    ("disable", "enable", "fail", "value_not_required"),
    ("disable", None, "unknown", "setting_absent"),
])
def test_2_1_7_usb_auto_install(cfg, image, verdict, code):
    body = f"    set auto-install-config {cfg}\n" + (f"    set auto-install-image {image}\n" if image else "")
    result = check("2.1.7", globals_block() + "config system auto-install\n" + body + "end\n")
    assert (result.verdict, result.reason_code) == (verdict, code)
    if verdict == "fail":
        assert result.lines == [5 if cfg == "enable" else 6]


def test_2_1_7_missing_section_is_unknown_not_default_disabled():
    result = check("2.1.7", globals_block("set admintimeout 5"))
    assert (result.verdict, result.reason_code) == ("unknown", "section_absent")
    assert "not assumed" in reason_text(result.reason_code, result.params)


# ---------------------------------------------------------------- 2.1.9
@pytest.mark.parametrize("line,verdict,code", [
    ("set strong-crypto enable", "pass", "value_as_required"),
    ("set strong-crypto disable", "fail", "value_not_required"),
    ("unset strong-crypto", "unknown", "setting_absent"),
    ("set admintimeout 5", "unknown", "setting_absent"),
    ("set strong-crypto maybe", "unknown", "value_unrecognised"),
])
def test_2_1_9_strong_crypto(line, verdict, code):
    result = check("2.1.9", globals_block(line))
    assert (result.verdict, result.reason_code) == (verdict, code)
    assert result.lines == ([3] if "strong-crypto" in line and not line.startswith("unset") else [])


# ---------------------------------------------------------------- 2.2.2
@pytest.mark.parametrize("threshold,duration,verdict,code", [
    (3, 900, "pass", "lockout_as_required"),
    (10, 60, "fail", "lockout_weaker"),
    (3, 60, "fail", "lockout_weaker"),          # the FortiOS factory default fails the literal criterion
    (4, 900, "fail", "lockout_weaker"),
    (2, 900, "unknown", "lockout_stricter"),    # stricter than "set at": an undecided interpretation
    (3, 1800, "unknown", "lockout_stricter"),
    (1, 60, "fail", "lockout_weaker"),          # mixed: the weaker value decides
])
def test_2_2_2_lockout(threshold, duration, verdict, code):
    result = check("2.2.2", globals_block(f"set admin-lockout-threshold {threshold}", f"set admin-lockout-duration {duration}"))
    assert (result.verdict, result.reason_code) == (verdict, code) and result.lines == [3, 4]
    assert result.params["required_threshold"] == 3 and result.params["required_duration"] == 900


def test_2_2_2_one_value_missing_is_unknown():
    result = check("2.2.2", globals_block("set admin-lockout-threshold 3"))
    assert (result.verdict, result.reason_code) == ("unknown", "setting_absent")
    assert result.params["settings"] == ["admin-lockout-duration"] and result.lines == [3]


# ---------------------------------------------------------------- 2.4.4
@pytest.mark.parametrize("minutes,verdict,code", [
    (5, "pass", "timeout_as_remediation"), (30, "fail", "timeout_above_flagged"), (16, "fail", "timeout_above_flagged"),
    (15, "unknown", "timeout_in_undefined_band"), (6, "unknown", "timeout_in_undefined_band"),
    (1, "unknown", "timeout_stricter"),
])
def test_2_4_4_idle_timeout(minutes, verdict, code):
    result = check("2.4.4", globals_block(f"set admintimeout {minutes}"))
    assert (result.verdict, result.reason_code, result.lines) == (verdict, code, [3])


def test_2_4_4_absent_is_unknown_even_though_the_default_would_pass():
    result = check("2.4.4", globals_block("set strong-crypto enable"))
    assert (result.verdict, result.reason_code) == ("unknown", "setting_absent")


# ---------------------------------------------------------------- 2.4.5
def interfaces(*blocks: str) -> str:
    return globals_block() + "config system interface\n" + "".join(blocks) + "end\n"


def iface(name: str, *lines: str) -> str:
    return f"    edit \"{name}\"\n        set vdom \"root\"\n" + "".join(f"        {l}\n" for l in lines) + "    next\n"


def test_2_4_5_http_or_telnet_on_any_interface_fails_with_that_line():
    text = interfaces(iface("mgmt1", "set allowaccess ping https ssh"), iface("lan7", "set ip 172.16.9.1 255.255.255.0",
                                                                               "set allowaccess https telnet"))
    result = check("2.4.5", text)
    assert (result.verdict, result.reason_code) == ("fail", "insecure_access_enabled")
    assert result.params["interfaces"] == [{"interface": "lan7", "line": 12, "found": ["telnet"],
                                            "allowaccess": ["https", "telnet"], "lines": [12]}]
    assert result.lines == [12] and "lan7 allows telnet" in reason_text(result.reason_code, result.params)


def test_2_4_5_every_interface_stated_without_http_telnet_passes():
    result = check("2.4.5", interfaces(iface("a1", "set allowaccess https ssh"), iface("a2", "unset allowaccess")))
    assert (result.verdict, result.reason_code) == ("pass", "no_insecure_access") and result.lines == [7, 11]


def test_2_4_5_an_interface_without_a_statement_makes_the_device_unknown_not_pass():
    result = check("2.4.5", interfaces(iface("a1", "set allowaccess https ssh"), iface("x9", "set ip 10.9.9.1 255.255.255.0")))
    assert (result.verdict, result.reason_code) == ("unknown", "access_not_stated")
    assert result.params["interfaces"] == [{"interface": "x9", "line": 9}] and result.lines == [7]


def test_2_4_5_without_an_interface_section_is_unknown():
    assert check("2.4.5", globals_block()).reason_code == "section_absent"


# ---------------------------------------------------------------- 3.2
def policies(*blocks: str, extra: str = "") -> str:
    return globals_block() + extra + "config firewall policy\n" + "".join(blocks) + "end\n"


def policy(pid: int, *lines: str) -> str:
    return f"    edit {pid}\n" + "".join(f"        {l}\n" for l in lines) + "    next\n"


LITERAL = {**CRITERIA["3.2"], "scope": "every_policy"}


def test_3_2_counts_enabled_permitting_policies_and_reports_deny_and_disabled_ones_apart():
    """Profile scope permitting_in_effect (TwinSight's recorded interpretation): an enabled accept policy with ALL fails; a deny
    rule and a disabled policy that name ALL are reported under `excluded`, never counted and never a Pass."""
    text = policies(policy(12, "set action accept", "set service \"HTTPS\""),
                    policy(13, "set action deny", "set service \"ALL\""),
                    policy(14, "set status disable", "set action accept", "set service \"DNS\" \"ALL\""),
                    policy(15, "set action accept", "set service \"ALL\""))
    result = check("3.2", text)
    assert (result.verdict, result.reason_code) == ("fail", "policy_uses_all")
    assert [(p["policy"], p["action"], p["status"], p["line"]) for p in result.params["policies"]] == [("15", "accept", None, 20)]
    assert [(e["policy"], e["excluded_as"], e["action_stated"]) for e in result.params["excluded"]] == [("13", "deny_rule", True), ("14", "disabled", True)]
    assert result.lines == [20] and result.params["total_policies"] == 4 and result.params["scope_rule"] == "permitting_in_effect"
    # without policy 15 the device passes, and the excluded ones are still reported, with their lines as evidence
    result = check("3.2", policies(policy(12, "set action accept", "set service \"HTTPS\""),
                                   policy(13, "set action deny", "set service \"ALL\""),
                                   policy(14, "set status disable", "set action accept", "set service \"DNS\" \"ALL\"")))
    assert (result.verdict, result.reason_code) == ("pass", "no_permitting_policy_uses_all")
    assert [e["policy"] for e in result.params["excluded"]] == ["13", "14"] and {11, 16} <= set(result.lines)


def test_3_2_documented_defaults_apply_when_the_export_prints_no_action_or_status_line():
    """FortiOS prints nothing for a default value. No action line -> deny (excluded, action_stated False); no status line ->
    enable (in effect). The physical-lab policy 1 is exactly this shape."""
    result = check("3.2", policies(policy(1, "set srcaddr \"all\"", "set service \"ALL\""),
                                   policy(2, "set action accept", "set service \"HTTPS\"")))
    assert (result.verdict, result.reason_code) == ("pass", "no_permitting_policy_uses_all")
    [e] = result.params["excluded"]
    assert (e["policy"], e["excluded_as"], e["action_stated"], e["effective_action"], e["effective_status"]) == ("1", "deny_rule", False, "deny", "enable")
    # an accept policy without a status line is in effect and counts
    result = check("3.2", policies(policy(1, "set action accept", "set service \"ALL\"")))
    assert result.verdict == "fail" and result.params["policies"][0]["status_stated"] is False


def test_3_2_unclear_action_or_status_is_unknown_never_pass():
    for odd in (policy(1, "set action redirect", "set service \"ALL\""), policy(1, "set status maybe", "set action accept", "set service \"ALL\""),
                policy(1, "set action accept deny", "set service \"ALL\"")):
        result = check("3.2", policies(odd))
        assert (result.verdict, result.reason_code) == ("unknown", "policy_scope_unsettled"), odd
        assert result.params["unsettled"][0]["unsettled"] in ("action", "status")
    # an unclear action or status on a policy whose service is NOT ALL is recorded too: never a Pass (review of 30 Nov)
    for odd in (policy(1, "set action unsupported", "set status enable", "set service \"HTTPS\""),
                policy(1, "set action accept", "set status unknown", "set service \"HTTPS\"")):
        result = check("3.2", policies(odd, policy(2, "set action accept", "set service \"SSH\"")))
        assert (result.verdict, result.reason_code) == ("unknown", "policy_scope_unsettled"), odd
        [u] = result.params["unsettled"]
        assert u["policy"] == "1" and u["names_all"] is False and u["service"] == ["HTTPS"]
        assert "cannot pass" in reason_text(result.reason_code, result.params)
    # unsettled policies never hide a counted failure
    result = check("3.2", policies(policy(1, "set action redirect", "set service \"ALL\""), policy(2, "set action accept", "set service \"ALL\"")))
    assert result.verdict == "fail" and [u["policy"] for u in result.params["unsettled"]] == ["1"]
    result = check("3.2", policies(policy(1, "set action unsupported", "set service \"HTTPS\""), policy(2, "set action accept", "set service \"ALL\"")))
    assert (result.verdict, result.reason_code) == ("fail", "policy_uses_all") and [u["policy"] for u in result.params["unsettled"]] == ["1"]
    # a deny rule referencing a group that contains ALL is excluded too, not Unknown
    group = "config firewall service group\n    edit \"G-OPS\"\n        set member \"HTTPS\" \"ALL\"\n    next\nend\n"
    result = check("3.2", policies(policy(5, "set action deny", "set service \"G-OPS\""), extra=group))
    assert result.verdict == "pass" and result.params["excluded"][0]["groups"] == ["G-OPS"]


def test_3_2_literal_scope_still_counts_every_policy_when_a_profile_asks_for_it():
    text = policies(policy(12, "set action accept", "set service \"HTTPS\""),
                    policy(13, "set action deny", "set service \"ALL\""),
                    policy(14, "set status disable", "set action accept", "set service \"DNS\" \"ALL\""))
    result = run_check("3.2", parse(text), LITERAL)
    assert (result.verdict, result.reason_code) == ("fail", "policy_uses_all")
    assert [(p["policy"], p["action"], p["status"], p["line"]) for p in result.params["policies"]] == [
        ("13", "deny", None, 11), ("14", "accept", "disable", 16)]
    assert result.lines == [11, 16] and result.params["excluded"] == [] and result.params["scope_rule"] == "every_policy"


def test_3_2_passes_when_no_policy_names_all():
    result = check("3.2", policies(policy(1, "set service \"HTTPS\""), policy(2, "set service \"SSH\" \"DNS\"")))
    assert (result.verdict, result.reason_code) == ("pass", "no_policy_uses_all") and result.params["total_policies"] == 2


def test_3_2_service_group_containing_all_is_unknown_not_pass():
    group = "config firewall service group\n    edit \"G-OPS\"\n        set member \"HTTPS\" \"ALL\"\n    next\nend\n"
    result = check("3.2", policies(policy(5, "set action accept", "set service \"G-OPS\""), extra=group))
    assert (result.verdict, result.reason_code) == ("unknown", "policy_group_contains_all")
    assert result.params["policies"][0]["groups"] == ["G-OPS"] and sorted(result.lines) == [6, 12]


def test_3_2_policy_without_a_service_statement_is_unknown():
    result = check("3.2", policies(policy(5, "set action accept")))
    assert (result.verdict, result.reason_code) == ("unknown", "policy_service_not_stated")


def test_3_2_not_applicable_without_policies():
    assert check("3.2", globals_block()).verdict == "not_applicable"
    assert check("3.2", globals_block() + "config firewall policy\nend\n").reason_code == "no_policies"


def test_3_2_vdom_mode_policies_are_found_in_their_vdom():
    text = ("config global\n" + globals_block() + "end\nconfig vdom\nedit root\nconfig firewall policy\n"
            + policy(1, "set action accept", "set service \"ALL\"") + "end\nnext\nend\n")
    result = check("3.2", text)
    assert result.verdict == "fail" and result.scope == "root" and result.params["policies"][0]["scope"] == "root"


# ---------------------------------------------------------------- device scope
FGT = globals_block("set admintimeout 5")
IOS = "hostname SRV-7\n!\ninterface GigabitEthernet0/0\n ip address 10.0.7.7 255.255.255.0\n!\nend\n"


def asset(**extra) -> dict:
    return {"id": "dev", "display_name": "DEV", "batfish_node": "dev", "config_file": "network/configs/dev.cfg",
            "interfaces": ["port1"], **extra}


def test_endpoint_standins_are_never_assessed():
    assert is_endpoint_standin(asset(ip="10.0.7.7"))
    assert is_endpoint_standin(asset(model_type="cisco_ios_endpoint_standin"))
    assert not is_endpoint_standin(asset(role="firewall"))
    scope = device_scope(asset(ip="10.0.0.9", software={"vendor": "Fortinet", "product": "FortiOS", "version": "7.2.6"}), FGT, PROFILE)
    assert (scope["status"], scope["reason_code"]) == ("not_assessed", "endpoint_standin")


def test_no_version_information_is_not_assessed_with_a_reason():
    scope = device_scope(asset(role="firewall"), FGT, PROFILE)
    assert (scope["status"], scope["reason_code"]) == ("not_assessed", "version_unknown")
    assert "no configuration header" in reason_text(scope["reason_code"], scope["params"])


def test_ios_device_without_software_is_not_assessed_as_no_vendor_information():
    scope = device_scope(asset(role="router"), IOS, PROFILE)
    assert (scope["status"], scope["reason_code"]) == ("not_assessed", "no_vendor_information")
    scope = device_scope(asset(role="router", software={"vendor": "Cisco", "product": "IOS", "version": "15.9"}), IOS, PROFILE)
    assert (scope["status"], scope["reason_code"]) == ("not_assessed", "vendor_not_covered")


def test_declared_version_assesses_and_keeps_provenance():
    scope = device_scope(asset(software={"vendor": "Fortinet", "product": "FortiOS", "version": "7.2.6",
                                         "provenance": "synthetic_declared_test_target"}), FGT, PROFILE)
    assert scope["status"] == "assessed" and scope["params"]["version_status"] == "declared"
    assert scope["software"]["declared"]["provenance"] == "synthetic_declared_test_target" and scope["software"]["observed"] is None


def test_header_version_is_observed_and_a_disagreeing_declaration_is_a_conflict():
    header = "#config-version=FG100F-7.2.8-FW-build1639-230530:opmode=0:vdom=0:user=admin\n"
    scope = device_scope(asset(), header + FGT, PROFILE)
    assert scope["status"] == "assessed" and scope["params"] == {"version_status": "observed", "version": "7.2.8", "software_label": "FortiOS", "profile_vendor": "fortios"}
    assert scope["software"]["observed"] == {"version": "7.2.8", "model": "FG100F", "build": "1639", "line": 1}
    agree = device_scope(asset(software={"vendor": "Fortinet", "version": "7.2.8"}), header + FGT, PROFILE)
    assert agree["params"]["version_status"] == "agree"
    conflict = device_scope(asset(software={"vendor": "Fortinet", "version": "7.2.6"}), header + FGT, PROFILE)
    assert (conflict["status"], conflict["reason_code"]) == ("not_assessed", "version_conflict")
    assert "7.2.8" in conflict["params"]["detail"] and "7.2.6" in conflict["params"]["detail"]


@pytest.mark.parametrize("version", ["7.4.5", "7.0.12", "6.4.14", "7.3.0"])
def test_versions_outside_7_2_are_not_covered(version):
    scope = device_scope(asset(software={"vendor": "Fortinet", "version": version}), FGT, PROFILE)
    assert (scope["status"], scope["reason_code"]) == ("not_assessed", "version_not_covered")
    assert scope["params"]["max_version_exclusive"] == "7.3.0"


def test_vendor_declared_fortinet_but_ios_text_is_a_conflict():
    scope = device_scope(asset(software={"vendor": "Fortinet", "version": "7.2.6"}), IOS, PROFILE)
    assert (scope["status"], scope["reason_code"]) == ("not_assessed", "vendor_conflict")


def test_assess_device_runs_every_profile_recommendation_for_an_assessed_device():
    out = assess_device(asset(software={"vendor": "Fortinet", "version": "7.2.1"}), FGT, PROFILE)
    assert [r["recommendation_id"] for r in out["results"]] == PROFILE["recommendations"]
    verdicts = {r["recommendation_id"]: r["verdict"] for r in out["results"]}
    assert verdicts == {"2.1.7": "unknown", "2.1.9": "unknown", "2.2.2": "unknown", "2.4.4": "pass",
                        "2.4.5": "unknown", "3.2": "not_applicable"}
    assert assess_device(asset(), FGT, PROFILE)["results"] == []


# ---------------------------------------------------------------- catalogue and wording
def test_profile_refuses_tailoring_and_unknown_recommendations():
    good = dict(PROFILE)
    with pytest.raises(catalog.CatalogError, match="tailoring"):
        catalog.validate_profile({**good, "tailoring": {"2.4.4": {"max_minutes": 15}}})
    with pytest.raises(catalog.CatalogError, match="not in reference"):
        catalog.validate_profile({**good, "recommendations": ["9.9.9"], "criteria": {"9.9.9": {}}})
    with pytest.raises(catalog.CatalogError, match="Unknown assessment profile"):
        catalog.get_profile("nope")
    described = catalog.describe_profile(PROFILE)
    assert [r["id"] for r in described["recommendations"]] == ["2.1.7", "2.1.9", "2.2.2", "2.4.4", "2.4.5", "3.2"]
    assert described["reference"]["version"] == "v1.4.1" and described["recommendations"][3]["pages"] == "76-77"


def test_reference_holds_identifiers_only_and_wording_never_mentions_the_engine():
    ref = catalog.references()["cis-fortigate-7.0.x-v1.4.1"]
    for entry in ref["recommendations"].values():
        assert set(entry) == {"title", "level", "assessment", "pages"} and len(entry["title"]) < 80
    for code in ("setting_absent", "lockout_weaker", "policy_uses_all", "access_not_stated", "version_unknown"):
        text = reason_text(code, {"settings": ["x"], "section": "s", "threshold": 1, "duration": 1, "required_threshold": 3,
                                  "required_duration": 900, "policies": [], "total_policies": 0, "service_name": "ALL",
                                  "interfaces": [], "forbidden": ["http"]})
        assert text and "batfish" not in text.lower()
    assert correction_text("2.4.5", "pass") is None and "https" in correction_text("2.4.5", "fail")
    assert "explicit" in correction_text("2.1.9", "unknown")
