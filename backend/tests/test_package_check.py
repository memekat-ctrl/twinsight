"""The static package check reads counts from the package and reports every problem."""
from pathlib import Path

import pytest

from app.services.package_check import check_package, find_package_root
from tests.package_factory import package_files, write_tree

BASELINE = Path(__file__).resolve().parents[2] / "TwinSight_Baseline_01" / "package"


def build(tmp_path, edit=None):
    files = package_files(prefix="")
    if edit:
        edit(files)
    write_tree(tmp_path, files)
    return check_package(tmp_path)


def codes(result, severity):
    return {i["code"] for i in result["issues"] if i["severity"] == severity}


def test_valid_package_is_ready_with_counts_from_the_package(tmp_path):
    result = build(tmp_path)
    assert result["result"] == "ready", result["issues"]
    s = result["summary"]
    assert (s["devices"], s["configs"], s["cables"], s["access_requirements"]) == (3, 3, 2, 1)
    assert result["batfish_checked"] is False


def test_missing_cabling_blocks(tmp_path):
    result = build(tmp_path, lambda f: f.pop("network/batfish/layer1_topology.json"))
    assert result["result"] == "blocked" and "missing_cabling" in codes(result, "error")


def test_hostname_mismatch_blocks(tmp_path):
    def edit(f):
        f["network/configs/sw1.cfg"] = f["network/configs/sw1.cfg"].replace("hostname SW1", "hostname SW9")
    result = build(tmp_path, edit)
    assert "hostname_mismatch" in codes(result, "error")


def test_fortigate_hostname_is_recognised(tmp_path):
    def edit(f):
        f["network/configs/sw1.cfg"] = 'config system global\n    set hostname "SW1"\nend\n'
    assert build(tmp_path, edit)["result"] == "ready"


def test_cable_to_unknown_port_blocks(tmp_path):
    def edit(f):
        f["network/batfish/layer1_topology.json"]["edges"][0]["node1"]["interfaceName"] = "GigabitEthernet0/9"
    assert "cable_unknown_port" in codes(build(tmp_path, edit), "error")


def test_port_used_twice_blocks(tmp_path):
    def edit(f):
        edges = f["network/batfish/layer1_topology.json"]["edges"]
        edges[1]["node1"]["interfaceName"] = "GigabitEthernet0/1"
    assert "port_reused" in codes(build(tmp_path, edit), "error")


def test_unknown_scope_in_requirement_blocks(tmp_path):
    def edit(f):
        f["requirements.json"]["access"][0]["destinations"] = ["nowhere"]
    assert "unknown_scope" in codes(build(tmp_path, edit), "error")


def test_missing_evidence_is_only_a_warning(tmp_path):
    def edit(f):
        f.pop("evidence/services.json")
        f["manifest.json"]["evidence_files"] = ["evidence/interfaces.json"]
    result = build(tmp_path, edit)
    assert result["result"] == "ready" and "no_evidence" in codes(result, "warning")


def test_undescribed_config_is_a_warning(tmp_path):
    def edit(f):
        f["network/configs/extra.cfg"] = "hostname EXTRA\nend\n"
    result = build(tmp_path, edit)
    assert result["result"] == "ready" and "undescribed_config" in codes(result, "warning")


def test_reference_outside_package_is_refused(tmp_path):
    def edit(f):
        f["manifest.json"]["assets_file"] = "../outside.json"
    assert "unsafe_reference" in codes(build(tmp_path, edit), "error")


def test_package_root_needs_exactly_one_manifest(tmp_path):
    write_tree(tmp_path, {"a/manifest.json": {}, "b/manifest.json": {}})
    assert find_package_root(tmp_path) is None


@pytest.mark.skipif(not BASELINE.is_dir(), reason="TwinSight_Baseline_01 not present next to backend/")
def test_real_baseline_package_is_ready():
    result = check_package(BASELINE)
    assert result["result"] == "ready", result["issues"]
    s = result["summary"]
    assert (s["devices"], s["cables"], s["access_requirements"]) == (12, 11, 17)


def test_any_protocol_and_port_are_accepted(tmp_path):
    def edit(f):
        f["requirements.json"]["access"][0].update(ip_protocols="any", destination_ports="any", expected="deny")
    assert build(tmp_path, edit)["result"] == "ready"


def test_bad_protocol_and_port_block(tmp_path):
    def edit(f):
        f["requirements.json"]["access"][0].update(ip_protocols=["HTTP"], destination_ports=[70000])
    errors = [i["message"] for i in build(tmp_path, edit)["issues"] if i["severity"] == "error"]
    assert any("ip_protocols" in m for m in errors) and any("70000" in m for m in errors)
