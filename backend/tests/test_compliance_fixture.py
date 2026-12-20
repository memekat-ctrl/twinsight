"""The synthetic compliance fixture (S9 + management settings, draft r2): the two firewall configurations as
shipped in the package, with the version declared in assets.json as the package does. The expected matrix
lives HERE, in the tests, never in application code. Note P-FW 2.4.5: two interfaces have no allowaccess
statement, so the device is Unknown, not Pass — the uploaded text is not known to be a complete export."""
from pathlib import Path

from app.services.compliance.catalog import get_profile
from app.services.compliance.runner import assess_device

FIXTURE = Path(__file__).parent / "fixtures" / "compliance_s9_r2"
SOFTWARE = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.2.6", "provenance": "synthetic_declared_test_target"}

EXPECTED = {
    "i-fw": {"2.1.7": ("fail", [187, 188]), "2.1.9": ("fail", [6]), "2.2.2": ("fail", [4, 5]), "2.4.4": ("pass", [3]),
             "2.4.5": ("fail", [12]), "3.2": ("fail", [111])},
    "p-fw": {"2.1.7": ("pass", [129, 130]), "2.1.9": ("pass", [6]), "2.2.2": ("pass", [4, 5]), "2.4.4": ("fail", [3]),
             "2.4.5": ("unknown", [17]), "3.2": ("pass", [85])},
}


def _asset(name: str, declared: bool = True) -> dict:
    asset = {"id": name, "display_name": name.upper(), "batfish_node": name, "role": "firewall",
             "config_file": f"network/configs/{name}.cfg", "interfaces": ["port1", "port2", "port3"]}
    if declared:
        asset["software"] = dict(SOFTWARE)
    return asset


def test_draft_r2_matrix_matches_the_intended_outcomes():
    profile = get_profile(None)
    for name, expected in EXPECTED.items():
        text = (FIXTURE / f"{name}.cfg").read_text(encoding="utf-8")
        out = assess_device(_asset(name), text, profile)
        assert out["scope"]["status"] == "assessed" and out["scope"]["params"]["version_status"] == "declared"
        got = {r["recommendation_id"]: (r["verdict"], r["lines"]) for r in out["results"]}
        assert got == expected, name


def test_p_fw_access_is_unknown_because_two_interfaces_say_nothing():
    out = assess_device(_asset("p-fw"), (FIXTURE / "p-fw.cfg").read_text(encoding="utf-8"), get_profile(None))
    access = next(r for r in out["results"] if r["recommendation_id"] == "2.4.5")
    assert access["reason_code"] == "access_not_stated"
    assert [i["interface"] for i in access["params"]["interfaces"]] == ["port1", "port3"]
    assert [i["interface"] for i in access["params"]["stated"]] == ["port2"]


def test_the_same_configurations_without_a_declared_version_are_not_assessed():
    """The original S9 export shape: no header, no software entry → Not assessed, never assessed by guesswork."""
    out = assess_device(_asset("i-fw", declared=False), (FIXTURE / "i-fw.cfg").read_text(encoding="utf-8"), get_profile(None))
    assert out["scope"] == {"status": "not_assessed", "reason_code": "version_unknown",
                                "params": {"version_status": "none", "version": None, "software_label": "FortiOS", "profile_vendor": "fortios"}, "software": out["scope"]["software"]}
    assert out["results"] == []
