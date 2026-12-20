"""Slice 1 (29 Nov): FortiOS 6.0 profile with per-control firmware verification, password policy compared by the
benchmark's own wording (minimums / exact / upper bound / override), the deny-rule note on 3.2, and the separation
between the unprepared configuration (compliance) and the prepared copy (engine)."""
import copy

import pytest

from app.services.compliance import catalog
from app.services.compliance.checks import run_check
from app.services.compliance.fortios import parse
from app.services.compliance.runner import assess_device, device_scope
from app.services.compliance.wording import reason_text
from app.services.preparation import prepare_text

P60 = catalog.get_profile("cis-fgt-controls-fortios60-v1")
P72 = catalog.get_profile("cis-fgt-7.2-expanded-v1")
CRIT = P72["criteria"]["2.2.1"]
HEADER_603 = "#config-version=FGT61E-6.0.3-FW-build0200-181009:opmode=0:vdom=0:user=admin\n"

POLICY = {"status": "enable", "apply-to": "admin-password ipsec-preshared-key", "minimum-length": "8",
          "min-lower-case-letter": "1", "min-upper-case-letter": "1", "min-non-alphanumeric": "1", "min-number": "1",
          "expire-status": "enable", "expire-day": "90", "reuse-password": "disable"}


def pw(**changes):
    values = dict(POLICY)
    values.update(changes)
    body = "".join(f"    set {k} {v}\n" for k, v in values.items() if v is not None)
    return 'config system global\n    set hostname "BR-FW-3"\nend\nconfig system password-policy\n' + body + "end\n"


def check(text):
    return run_check("2.2.1", parse(text), CRIT)


def outcome(result, key):
    return next(s for s in result.params["settings"] if s["setting"] == key)


# ---------------------------------------------------------------- password policy semantics
def test_the_remediation_values_pass_with_line_evidence():
    r = check(pw())
    assert (r.verdict, r.reason_code) == ("pass", "password_policy_meets") and r.lines == list(range(5, 15))


@pytest.mark.parametrize("key,value", [("minimum-length", "12"), ("min-lower-case-letter", "3"), ("min-upper-case-letter", "2"),
                                       ("min-non-alphanumeric", "4"), ("min-number", "2")])
def test_stronger_minimums_pass(key, value):
    r = check(pw(**{key: value}))
    assert r.verdict == "pass" and outcome(r, key)["outcome"] == "pass"


@pytest.mark.parametrize("key,value", [("min-lower-case-letter", "0"), ("min-number", "0"), ("min-non-alphanumeric", "0")])
def test_weaker_minimums_fail(key, value):
    r = check(pw(**{key: value}))
    assert r.verdict == "fail" and outcome(r, key)["reason"] == "weaker"
    assert f"{key} {value} (weaker; recommended 1)" in reason_text(r.reason_code, r.params)


def test_expiry_is_an_upper_bound_longer_fails_shorter_is_unsettled():
    assert check(pw(**{"expire-day": "180"})).verdict == "fail"
    r = check(pw(**{"expire-day": "30"}))
    assert r.verdict == "unknown" and outcome(r, "expire-day")["reason"] == "stricter_unsettled"
    assert "not settled" in reason_text(r.reason_code, r.params)
    assert check(pw(**{"expire-status": "disable"})).verdict == "fail"


def test_reuse_is_exact_and_overridden_by_change_4_characters():
    assert check(pw(**{"reuse-password": "enable"})).verdict == "fail"
    r = check(pw(**{"reuse-password": "enable", "change-4-characters": "enable"}))
    assert r.verdict == "unknown" and outcome(r, "reuse-password")["reason"] == "overridden"
    assert check(pw(**{"change-4-characters": "enable"})).verdict == "pass"      # reuse already disabled


def test_scope_must_include_both_and_status_must_be_enabled():
    r = check(pw(**{"apply-to": "admin-password"}))
    assert r.verdict == "fail" and outcome(r, "apply-to")["reason"] == "missing_scope"
    assert check(pw(**{"apply-to": "admin-password vpn-key"})).verdict == "unknown"
    assert check(pw(status="disable")).verdict == "fail"


def test_absent_repeated_invalid_and_out_of_range_are_unknown():
    assert check(pw(**{"expire-day": None})).verdict == "unknown"
    assert check(pw(**{"minimum-length": "banana"})).verdict == "unknown"
    assert check(pw(**{"minimum-length": "6"})).verdict == "unknown"             # outside the documented 8-128 range
    assert check(pw(status="maybe")).verdict == "unknown"
    assert check(pw().replace("    set min-number 1\n", "    set min-number 1\n    set min-number 2\n")).verdict == "unknown"
    assert check('config system global\n    set hostname "X"\nend\n').reason_code == "section_absent"
    assert check(pw()[:-len("end\n")]).reason_code == "config_structure_unreliable"     # unclosed block


def test_a_weaker_setting_beats_an_unsettled_one():
    r = check(pw(**{"expire-day": None, "min-number": "0"}))
    assert r.verdict == "fail" and "Not settled: expire-day" in reason_text(r.reason_code, r.params)


def test_comparison_rules_come_from_the_profile_not_the_code():
    custom = copy.deepcopy(CRIT)
    custom["settings"]["minimum-length"]["value"] = 14
    assert run_check("2.2.1", parse(pw(**{"minimum-length": "12"})), custom).verdict == "fail"
    assert run_check("2.2.1", parse(pw(**{"minimum-length": "16"})), custom).verdict == "pass"


# ---------------------------------------------------------------- FortiOS 6.0 profile
def test_a_603_header_is_assessed_by_the_60_profile_and_not_by_the_72_profiles():
    asset = {"id": "fw1", "display_name": "FW1", "batfish_node": "fw1", "config_file": "x", "interfaces": []}
    assert device_scope(asset, HEADER_603 + pw(), P60)["status"] == "assessed"
    assert device_scope(asset, HEADER_603 + pw(), P72)["reason_code"] == "version_not_covered"
    out = assess_device(asset, HEADER_603 + pw(), P60)
    assert [r["recommendation_id"] for r in out["results"]] == P60["recommendations"]
    assert next(r for r in out["results"] if r["recommendation_id"] == "2.2.1")["verdict"] == "pass"
    seventwo = "#config-version=FG100F-7.2.6-FW-build1575-230509:opmode=0\n"
    assert device_scope(asset, seventwo + pw(), P60)["reason_code"] == "version_not_covered"


def test_unverified_controls_cannot_be_assessed():
    broken = copy.deepcopy(P60)
    broken["firmware_verification"]["controls"]["2.4.5"]["status"] = "pending"
    with pytest.raises(catalog.CatalogError, match="2.4.5 has no verified firmware compatibility record"):
        catalog.validate_profile(broken)
    moved = copy.deepcopy(P60)
    moved["recommendations"].remove("3.2")
    moved["firmware_verification"]["not_assessed"] = {"3.2": "not verified for this firmware"}
    catalog.validate_profile(moved)                         # an unverified control may only appear as not assessed
    moved["firmware_verification"]["not_assessed"]["3.2"] = ""
    with pytest.raises(catalog.CatalogError, match="needs a reason"):
        catalog.validate_profile(moved)
    nodocs = copy.deepcopy(P60)
    nodocs["firmware_verification"]["controls"]["2.1.7"]["documents"] = []
    with pytest.raises(catalog.CatalogError):
        catalog.validate_profile(nodocs)


# ---------------------------------------------------------------- 3.2: scoped reading, deny / implied-deny / disabled reported apart
LITERAL_32 = {**P60["criteria"]["3.2"], "scope": "every_policy"}


def test_all_service_on_a_deny_rule_is_excluded_and_the_wording_says_it_permits_nothing():
    text = ('config system global\n    set hostname "X"\nend\nconfig firewall policy\n    edit 1\n        set action deny\n'
            '        set service "ALL"\n    next\n    edit 2\n        set action accept\n        set service "HTTPS"\n    next\nend\n')
    r = run_check("3.2", parse(text), P60["criteria"]["3.2"])
    assert (r.verdict, r.reason_code) == ("pass", "no_permitting_policy_uses_all")
    out = reason_text(r.reason_code, r.params)
    assert "No enabled, traffic-permitting policy uses the service ALL" in out
    assert "Not counted, reported separately: policy 1 — deny rule. These permit no traffic; they are excluded from this check, not passed by it." in out
    # the same text under the literal scope still fails and still says the rule permits nothing (benchmark deviation)
    lit = run_check("3.2", parse(text), LITERAL_32)
    lit_out = reason_text(lit.reason_code, lit.params)
    assert lit.verdict == "fail" and "Policy 1 (deny) is a deny rule" in lit_out and "not evidence that traffic is permitted" in lit_out
    accept = text.replace("set action deny", "set action accept")
    r2 = run_check("3.2", parse(accept), P60["criteria"]["3.2"])
    assert r2.verdict == "fail" and "Counted: enabled policies that can permit traffic" in reason_text(r2.reason_code, r2.params)
    assert "Not counted" not in reason_text(r2.reason_code, r2.params)


def test_physical_lab_shape_policy_without_an_action_line_is_an_implied_deny_and_a_disabled_one_not_in_effect():
    """The physical-lab exports: policy 1 names ALL and has NO action line (FortiOS prints nothing for the deny default;
    6.0 CLI reference, firewall policy, default value deny). Scoped reading: excluded with the documented-default note."""
    text = ('config system global\n    set hostname "X"\nend\nconfig firewall policy\n    edit 2\n        set action accept\n'
            '        set service "HTTPS"\n    next\n    edit 1\n        set srcaddr "all"\n        set service "ALL"\n    next\nend\n')
    r = run_check("3.2", parse(text), P60["criteria"]["3.2"])
    assert r.verdict == "pass" and r.params["excluded"][0]["action"] is None and r.params["excluded"][0]["action_stated"] is False
    out = reason_text(r.reason_code, r.params)
    assert "policy 1 — deny rule: no action line, which FortiOS treats as deny (documented default)" in out
    disabled = text.replace('        set srcaddr "all"\n', '        set status disable\n        set action accept\n')
    r2 = run_check("3.2", parse(disabled), P60["criteria"]["3.2"])
    assert r2.verdict == "pass" and "policy 1 — disabled, not in effect" in reason_text(r2.reason_code, r2.params)
    # literal scope wording for the same two shapes (a profile may still ask for it)
    lit = run_check("3.2", parse(text), LITERAL_32)
    assert lit.verdict == "fail" and "Policy 1 states no action line, which FortiOS treats as deny (documented default), so it is also a deny rule" in reason_text(lit.reason_code, lit.params)
    lit2 = run_check("3.2", parse(disabled), LITERAL_32)
    assert "Policy 1 (accept) is disabled and not in effect" in reason_text(lit2.reason_code, lit2.params)
    # the profile records the interpretation and the firmware semantics it relies on
    assert P60["criteria"]["3.2"]["scope"] == "permitting_in_effect" and "interpretation" in P60["criteria"]["3.2"]["basis"].lower()
    assert any("491762" in d for d in P60["firmware_verification"]["controls"]["3.2"]["documents"])
