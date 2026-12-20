"""Regression tests for the independent review of C1 (22 Nov): unreliable text is never judged, `append` is
read, nested/cyclic service groups and non-FortiOS Fortinet products are not passes, assessments stay
reproducible with the profile they applied, and a failed latest attempt is exposed as such."""
import shutil
from pathlib import Path

from sqlalchemy import select

from app.models import ComplianceAssessment, Snapshot
from app.services.compliance import catalog
from app.services.compliance.checks import run_check
from app.services.compliance.fortios import parse
from app.services.compliance.runner import assess_device, device_scope
from app.services.compliance.version import resolve
from app.services.compliance.wording import reason_text
from tests.test_compliance_api import FGT_CFG, firewall_package, sign_in, upload, version0

PROFILE = catalog.get_profile(None)
GLOBAL = "config system global\n    set hostname \"RV-FGT\"\n    set strong-crypto enable\n    set admintimeout 5\nend\n"


def check(rec: str, text: str):
    return run_check(rec, parse(text), PROFILE["criteria"][rec])


# ---------------------------------------------------------------- 1. parser problems reach the verdict
def test_unclosed_section_is_structural_and_every_check_is_unknown():
    text = "config system global\n    set hostname \"RV-FGT\"\n    set strong-crypto enable\n"      # no `end`
    config = parse(text)
    assert [p["problem"] for p in config.structural_problems] == ["section not closed"]
    for rec in PROFILE["recommendations"]:
        result = check(rec, text)
        assert (result.verdict, result.reason_code) == ("unknown", "config_structure_unreliable"), rec
        assert result.params["problems"][0]["line"] == 1 and "line 1" in reason_text(result.reason_code, result.params)


def test_stray_end_and_unclosed_edit_are_structural():
    assert check("2.1.9", GLOBAL + "end\n").reason_code == "config_structure_unreliable"              # end without config
    assert check("2.4.4", GLOBAL + "config system interface\n    edit \"port1\"\n        set vdom \"root\"\nend\n").reason_code == "config_structure_unreliable"
    assert check("2.1.9", "set strong-crypto enable\n" + GLOBAL).reason_code == "config_structure_unreliable"   # set outside any section


def test_unreadable_line_inside_a_section_makes_only_that_section_unknown():
    text = GLOBAL + ("config system interface\n    edit \"port1\"\n        set vdom \"root\"\n        set allowaccess https ssh\n"
                     "        frobnicate telnet\n    next\nend\n")
    access = check("2.4.5", text)
    assert (access.verdict, access.reason_code) == ("unknown", "section_unreliable")
    assert access.params["problems"] == [{"line": 10, "problem": "unrecognised line", "text": "frobnicate telnet"}]
    assert "frobnicate" in reason_text(access.reason_code, access.params)
    assert check("2.1.9", text).verdict == "pass" and check("2.4.4", text).verdict == "pass"   # other sections unaffected


def test_a_repeated_edit_name_makes_the_section_unknown():
    text = GLOBAL + ("config system interface\n    edit \"port1\"\n        set allowaccess https\n    next\n"
                     "    edit \"port1\"\n        set allowaccess https\n    next\nend\n")
    assert check("2.4.5", text).reason_code == "section_unreliable"


def test_problems_in_a_service_group_section_make_3_2_unknown():
    text = GLOBAL + ("config firewall service group\n    edit \"G1\"\n        bogus\n    next\nend\n"
                     "config firewall policy\n    edit 1\n        set service \"HTTPS\"\n    next\nend\n")
    assert check("3.2", text).reason_code == "section_unreliable"


# ---------------------------------------------------------------- 2. append / unselect
def test_append_adds_to_the_list_and_telnet_appended_fails_with_both_lines():
    text = GLOBAL + ("config system interface\n    edit port1\n        set allowaccess https ssh\n"
                     "        append allowaccess telnet\n    next\nend\n")
    parsed = parse(text)
    setting = parsed.find("system interface")[0].edits["port1"].settings["allowaccess"]
    assert setting.values == ["https", "ssh", "telnet"] and setting.lines == [8, 9] and not setting.partial
    assert parsed.problems == []
    result = check("2.4.5", text)
    assert (result.verdict, result.reason_code) == ("fail", "insecure_access_enabled")
    assert result.params["interfaces"][0]["found"] == ["telnet"] and result.lines == [8, 9]


def test_unselect_removes_from_the_list():
    text = GLOBAL + ("config system interface\n    edit port1\n        set allowaccess https ssh telnet\n"
                     "        unselect allowaccess telnet\n    next\nend\n")
    result = check("2.4.5", text)
    assert (result.verdict, result.reason_code) == ("pass", "no_insecure_access")
    assert parse(text).find("system interface")[0].edits["port1"].settings["allowaccess"].values == ["https", "ssh"]


def test_append_without_a_set_is_partial_fails_on_telnet_but_never_passes():
    telnet = GLOBAL + "config system interface\n    edit port1\n        append allowaccess telnet\n    next\nend\n"
    assert check("2.4.5", telnet).verdict == "fail"
    https = GLOBAL + "config system interface\n    edit port1\n        append allowaccess https\n    next\nend\n"
    result = check("2.4.5", https)
    assert (result.verdict, result.reason_code) == ("unknown", "access_not_stated")
    assert result.params["interfaces"] == [{"interface": "port1", "line": 8, "partial": True}]
    assert "never sets" in reason_text(result.reason_code, result.params)
    # a single-value setting touched by append is unrecognisable, not a pass
    assert check("2.1.9", "config system global\n    set hostname \"X\"\n    append strong-crypto enable\nend\n").reason_code == "setting_absent"
    assert check("2.1.9", "config system global\n    set hostname \"X\"\n    set strong-crypto enable\n    append strong-crypto disable\nend\n").reason_code == "value_unrecognised"


# ---------------------------------------------------------------- 3. nested and cyclic service groups
def groups(*defs: tuple[str, list[str]]) -> str:
    out = "config firewall service group\n"
    for name, members in defs:
        out += f"    edit \"{name}\"\n        set member {' '.join(f'\"{m}\"' for m in members)}\n    next\n"
    return out + "end\n"


def policy_using(service: str) -> str:
    return f"config firewall policy\n    edit 4\n        set action accept\n        set service \"{service}\"\n    next\nend\n"


def test_group_nested_two_levels_deep_containing_all_is_unknown_not_pass():
    text = GLOBAL + groups(("OUTER", ["HTTPS", "INNER"]), ("INNER", ["DNS", "ALL"])) + policy_using("OUTER")
    result = check("3.2", text)
    assert (result.verdict, result.reason_code) == ("unknown", "policy_group_contains_all")
    assert result.params["policies"][0]["groups"] == ["OUTER"]
    assert sorted(result.lines) == [8, 11, 17]       # OUTER member line, INNER member line, the policy's service line


def test_group_nested_three_levels_deep_is_still_found():
    text = GLOBAL + groups(("A", ["B"]), ("B", ["C"]), ("C", ["ALL"])) + policy_using("A")
    assert check("3.2", text).reason_code == "policy_group_contains_all"


def test_cyclic_groups_are_unknown_and_do_not_loop_forever():
    text = GLOBAL + groups(("A", ["B", "HTTPS"]), ("B", ["A"])) + policy_using("A")
    result = check("3.2", text)
    assert (result.verdict, result.reason_code) == ("unknown", "service_group_cycle")
    assert result.params["policies"][0]["groups"] == ["A"] and "loops back" in reason_text(result.reason_code, result.params)
    # a self-referencing group too
    assert check("3.2", GLOBAL + groups(("S", ["S", "DNS"])) + policy_using("S")).reason_code == "service_group_cycle"


def test_clean_nested_groups_with_predefined_members_still_pass():
    text = GLOBAL + groups(("WEB", ["HTTP", "HTTPS", "DNSGRP"]), ("DNSGRP", ["DNS"])) + policy_using("WEB")
    assert check("3.2", text).verdict == "pass"


def test_direct_all_outranks_a_group_cycle():
    text = GLOBAL + groups(("A", ["A"])) + ("config firewall policy\n    edit 1\n        set action accept\n        set service \"A\"\n    next\n"
                                          "    edit 2\n        set action accept\n        set service \"ALL\"\n    next\nend\n")
    assert check("3.2", text).reason_code == "policy_uses_all"


# ---------------------------------------------------------------- 4. declared product
def test_fortimanager_declaration_is_not_assessed_even_with_fortios_like_text():
    asset = {"id": "mgr", "display_name": "MGR", "batfish_node": "mgr", "config_file": "network/configs/mgr.cfg", "interfaces": [],
             "software": {"vendor": "Fortinet", "product": "FortiManager", "version": "7.2.6"}}
    info = resolve(GLOBAL, asset)
    assert info["status"] == "unsupported_product" and info["version"] is None
    scope = device_scope(asset, GLOBAL, PROFILE)
    assert (scope["status"], scope["reason_code"]) == ("not_assessed", "product_not_covered")
    assert "FortiManager" in reason_text(scope["reason_code"], scope["params"])
    assert assess_device(asset, GLOBAL, PROFILE)["results"] == []
    for product in ("FortiAnalyzer", "FortiSwitch", "FortiWeb"):
        asset["software"]["product"] = product
        assert device_scope(asset, GLOBAL, PROFILE)["reason_code"] == "product_not_covered", product
    for product in ("FortiOS", "FortiGate", "fortios"):
        asset["software"]["product"] = product
        assert device_scope(asset, GLOBAL, PROFILE)["status"] == "assessed", product
    asset["software"] = {"vendor": "Fortinet", "version": "7.2.6"}         # vendor only: the text decides
    assert device_scope(asset, GLOBAL, PROFILE)["status"] == "assessed"


# ---------------------------------------------------------------- 5. historical reproducibility
def test_results_are_rendered_from_the_profile_applied_not_the_catalogue_of_today(client, make_user, db_factory, monkeypatch):
    headers = sign_in(client, make_user)
    snapshot = upload(client, headers, firewall_package())
    v0 = version0(client, snapshot["id"])
    out = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()
    assert out["assessment"]["profile_note"] is None
    stored = db_factory().get(ComplianceAssessment, out["assessment"]["id"])
    assert stored.profile_snapshot["version"] == 2 and stored.profile_snapshot["criteria"]["2.4.4"]["remediation_minutes"] == 5
    assert [r["id"] for r in stored.profile_snapshot["recommendations"]] == PROFILE["recommendations"]
    # the catalogue moves on: a new profile version with different pages, criteria and one recommendation dropped
    changed = {**PROFILE, "version": 3, "recommendations": ["2.1.9"], "criteria": {"2.1.9": PROFILE["criteria"]["2.1.9"]}}
    monkeypatch.setattr(catalog, "profiles", lambda: {changed["id"]: changed})
    again = client.get(f"/versions/{v0['id']}/compliance").json()
    assert "Historical" in again["assessment"]["profile_note"] and "version 2" in again["assessment"]["profile_note"]
    fw = next(d for d in again["devices"] if d["asset_id"] == "core-fgt")
    assert len(fw["results"]) == 6                                            # all six as assessed, not today's one
    access = next(r for r in fw["results"] if r["recommendation"]["id"] == "2.4.4")
    assert access["recommendation"]["pages"] == "76-77" and access["criteria"]["remediation_minutes"] == 5
    # a profile removed from the catalogue is still rendered from the snapshot
    monkeypatch.setattr(catalog, "profiles", lambda: {})
    gone = client.get(f"/versions/{v0['id']}/compliance").json()
    assert "no longer in the catalogue" in gone["assessment"]["profile_note"]
    assert len(next(d for d in gone["devices"] if d["asset_id"] == "core-fgt")["results"]) == 6


# ---------------------------------------------------------------- 6. a failed latest attempt is exposed
def test_latest_failed_attempt_is_shown_and_the_earlier_success_is_only_history(client, make_user, db_factory, settings):
    headers = sign_in(client, make_user)
    snapshot = upload(client, headers, firewall_package())
    v0 = version0(client, snapshot["id"])
    first = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()
    stored = db_factory().get(Snapshot, snapshot["id"])
    assets_file = Path(settings.data_dir) / stored.storage_path / "assets.json"
    shutil.move(assets_file, assets_file.with_suffix(".bak"))          # simulate an unreadable package (never done by the app)
    try:
        failed = client.post(f"/versions/{v0['id']}/compliance", headers=headers)
        assert failed.status_code == 422 and "could not be completed" in failed.json()["detail"]
        out = client.get(f"/versions/{v0['id']}/compliance").json()
        assert out["status"] == "failed" and out["assessment"]["status"] == "failed" and out["assessment"]["error"]
        assert out["assessment"]["id"] != first["assessment"]["id"] and "devices" not in out
        assert out["latest_success"]["id"] == first["assessment"]["id"] and out["latest_success"]["historical"] is True
        assert "NOT current" in out["latest_success"]["note"]
        assert client.get(f"/snapshots/{snapshot['id']}/compliance").json()["status"] == "failed"
        detail = client.get(f"/compliance/assessments/{out['assessment']['id']}").json()
        assert detail["status"] == "failed" and detail["latest_success"]["id"] == first["assessment"]["id"]
        history = client.get(f"/versions/{v0['id']}/compliance/history").json()
        assert [h["status"] for h in history] == ["failed", "done"]
    finally:
        shutil.move(assets_file.with_suffix(".bak"), assets_file)
    # the earlier success is still readable by id, and a new success becomes current again
    assert client.get(f"/compliance/assessments/{first['assessment']['id']}").json()["status"] == "assessed"
    third = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()
    assert client.get(f"/versions/{v0['id']}/compliance").json()["assessment"]["id"] == third["assessment"]["id"]
    assert len(db_factory().scalars(select(ComplianceAssessment)).all()) == 3


def test_failed_attempt_records_the_profile_it_tried(client, make_user, db_factory, settings):
    headers = sign_in(client, make_user)
    snapshot = upload(client, headers, firewall_package())
    v0 = version0(client, snapshot["id"])
    stored = db_factory().get(Snapshot, snapshot["id"])
    assets_file = Path(settings.data_dir) / stored.storage_path / "assets.json"
    shutil.move(assets_file, assets_file.with_suffix(".bak"))
    try:
        client.post(f"/versions/{v0['id']}/compliance", headers=headers)
    finally:
        shutil.move(assets_file.with_suffix(".bak"), assets_file)
    row = db_factory().scalar(select(ComplianceAssessment))
    assert row.status == "failed" and row.profile_snapshot["id"] == PROFILE["id"]
    out = client.get(f"/versions/{v0['id']}/compliance").json()
    assert out["status"] == "failed" and out["latest_success"] is None


def test_fixture_matrix_unchanged_by_the_corrections():
    """The r2 fixture has no append, no groups, no parser problems: verdicts are as before."""
    fixture = Path(__file__).parent / "fixtures" / "compliance_s9_r2"
    asset = {"id": "i-fw", "display_name": "I-FW", "batfish_node": "i-fw", "config_file": "x", "interfaces": [],
             "software": {"vendor": "Fortinet", "product": "FortiOS", "version": "7.2.6"}}
    out = assess_device(asset, (fixture / "i-fw.cfg").read_text(encoding="utf-8"), PROFILE)
    assert out["scope"]["params"]["structural_problems"] == 0 and out["scope"]["params"]["parse_problems"] == 0
    assert {r["recommendation_id"]: r["verdict"] for r in out["results"]} == {
        "2.1.7": "fail", "2.1.9": "fail", "2.2.2": "fail", "2.4.4": "pass", "2.4.5": "fail", "3.2": "fail"}
    assert FGT_CFG.startswith("#config-version=")
