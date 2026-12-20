"""Projected interface restoration (Simulation Lab): an explicit assumption that a RECORDED interface is admin up and oper
up, stored beside the unchanged dated observation, exactly like the projected service restart. It changes no
configuration, enables no traffic path and resolves no configuration fault. Every case runs with demo-like and with
renamed devices and interfaces."""
import io
import json
import zipfile

import pytest

from app.services.issues import VersionView, evaluate_chain
from tests.test_simulation_api import SHUT_SW1, analysed
from tests.test_twin import simulated
from tests.package_factory import package_files
from tests.test_analysis_api import fake  # noqa: F401

NAMES = [("sw1", "GigabitEthernet0/2"), ("acc-sw-9", "TenGigabitEthernet1/0/7")]


def recorded_down_package(device, iface, config_shut=False):
    """The test package with IF-01's interface recorded admin down / oper down, renamed throughout the input."""
    files = package_files()
    if config_shut:
        files["package/network/configs/sw1.cfg"] = SHUT_SW1

    def rename(obj):
        if isinstance(obj, dict):
            return {rename(k): rename(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [rename(v) for v in obj]
        return device if obj == "sw1" else iface if obj == "GigabitEthernet0/2" else obj
    for key, value in list(files.items()):
        if isinstance(value, dict):
            files[key] = rename(value)
        elif key.endswith(".cfg"):        # the device's own configuration names the renamed host and interface too
            files[key] = value.replace("GigabitEthernet0/2", iface).replace("hostname SW1", f"hostname {device.upper()}")
    files["package/evidence/interfaces.json"]["records"][0].update(admin_state="down", oper_state="down",
                                                                   observed_at="2026-10-14T09:00:00+03:00", source="cmdb-export")
    return files


def interface_req(client, run):
    return next(r for r in client.get(f"/runs/{run}/requirements").json() if r["kind"] == "interface")


def issue_of(client, snapshot, version=None):
    q = "" if version is None else f"?version={version}"
    report = client.get(f"/snapshots/{snapshot['id']}/issues{q}").json()
    return next(i for i in report["issues"] if i["type"] == "interface_recorded_down"), report


@pytest.mark.parametrize("device,iface", NAMES)
def test_create_simulate_apply_persist_and_rollback(client, make_user, fake, device, iface):
    files = recorded_down_package(device, iface, config_shut=True)
    original = dict(files["package/evidence/interfaces.json"]["records"][0])
    headers, snapshot, run0, findings = analysed(client, make_user, fake, files)
    finding = next(f for f in findings if f["type"] == "interface_recorded_down")
    assert client.get(f"/findings/{finding['id']}").json()["supported_changes"] == ["assume_interface"]
    before = interface_req(client, run0)
    assert (before["status"], before["coverage"]) == ("fail", "recorded")

    # create: the change is evidence-only; a short or differently written interface name matches the same record
    short = iface.replace("TenGigabitEthernet", "Te").replace("GigabitEthernet", "Gi")
    cid = simulated(client, headers, finding["id"], {"type": "assume_interface", "asset_id": device, "interface": short})
    cand = client.get(f"/candidates/{cid}").json()
    assert cand["validation"] == "valid" and cand["result_state"] == "projected"
    assert [f["file"] for f in cand["changed_files"]] == ["evidence/interfaces.json"]            # no configuration file
    assert cand["comparison"]["verdict"] == "fix_needs_review" and cand["comparison"]["target_result"] == "projected"
    sim = interface_req(client, cand["candidate_run"]["id"])
    assert (sim["status"], sim["coverage"]) == ("pass", "projected")
    assert sim["original_record"] == {**{k: original.get(k) for k in ("admin_state", "oper_state", "observed_at", "source")},
                                      "state": None, "listening": None, "protocol": None, "port": None}
    assert sim["record"]["observed_at"] is None and "ASSUMED" in sim["record"]["source"]
    assert any("pending fresh evidence" in n for n in sim["notes"])
    report = client.get(f"/candidates/{cid}/issues").json()
    [issue] = [i for i in report["issues"] if i["type"] == "interface_recorded_down"]
    assert issue["status"] == "projected" and issue["closed_in"] is None
    assert any("Recorded observation (unchanged): admin down, oper down at 2026-10-14T09:00:00+03:00 (source: cmdb-export)" in e
               for e in issue["evidence"])

    # apply through the existing projected-candidate rules
    applied = client.post(f"/candidates/{cid}/apply", headers=headers)
    assert applied.status_code == 202, applied.text
    v1, run1 = applied.json()["version"], applied.json()["run"]["id"]
    after = interface_req(client, run1)
    assert (after["status"], after["coverage"]) == ("pass", "projected")
    issue, _ = issue_of(client, snapshot)
    assert issue["status"] == "projected"
    totals = client.get(f"/snapshots/{snapshot['id']}/overview").json()["requirements"]
    assert totals["projected_pass"] >= 1                                                         # counted apart from confirmed passes
    # the version's package keeps the observation and the assumption side by side
    pkg = zipfile.ZipFile(io.BytesIO(client.get(f"/versions/{v1['id']}/package").content))
    name = next(n for n in pkg.namelist() if n.endswith("evidence/interfaces.json"))
    [rec] = json.loads(pkg.read(name))["records"]
    assert {k: rec[k] for k in original} == original
    assert rec["projection"]["admin_state"] == "up" and rec["projection"]["oper_state"] == "up"

    # persistence: a re-analysis of v1, and v2 built on it by a real configuration repair, keep the assumption
    rerun = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    assert interface_req(client, rerun)["coverage"] == "projected"
    network = next(f for f in client.get(f"/runs/{rerun}/findings").json() if f["type"] != "interface_recorded_down")
    c2 = simulated(client, headers, network["id"], {"type": "no_shutdown", "device": device, "interface": iface})
    assert client.get(f"/candidates/{c2}").json()["result_state"] == "projected"       # still rests on the assumption
    applied2 = client.post(f"/candidates/{c2}/apply", headers=headers)
    assert applied2.status_code == 202, applied2.text
    run2 = applied2.json()["run"]["id"]
    assert interface_req(client, run2)["coverage"] == "projected"
    reqs2 = {r["code"]: r for r in client.get(f"/runs/{run2}/requirements").json()}
    assert reqs2["REQ-01"]["status"] == "pass" and reqs2["REQ-01"]["coverage"] != "projected"   # traffic fixed by the CONFIG repair
    issue2, _ = issue_of(client, snapshot)
    assert issue2["status"] == "projected"                                                    # the observation is still only assumed

    # rollback: activating v0 shows the recorded state again; v1 and v2 keep their projection
    versions = client.get(f"/snapshots/{snapshot['id']}/versions").json()
    v0 = next(v for v in versions if v["number"] == 0)
    client.post(f"/versions/{v0['id']}/activate", headers=headers)
    issue0, _ = issue_of(client, snapshot)
    assert issue0["status"] == "open"
    for number in (1, 2):
        issue_n, _ = issue_of(client, snapshot, version=number)
        assert issue_n["status"] == "projected"


@pytest.mark.parametrize("device,iface", NAMES)
def test_assuming_the_interface_up_does_not_repair_a_configuration_shutdown(client, make_user, fake, device, iface):
    files = recorded_down_package(device, iface, config_shut=True)
    headers, snapshot, run0, findings = analysed(client, make_user, fake, files)
    finding = next(f for f in findings if f["type"] == "interface_recorded_down")
    cid = simulated(client, headers, finding["id"], {"type": "assume_interface", "asset_id": device, "interface": iface})
    cand = client.get(f"/candidates/{cid}").json()
    run = cand["candidate_run"]["id"]
    reqs = {r["code"]: r for r in client.get(f"/runs/{run}/requirements").json()}
    assert reqs["IF-01"]["coverage"] == "projected" and reqs["IF-01"]["status"] == "pass"
    assert reqs["REQ-01"]["status"] == "fail"                                                    # traffic still fails
    assert any(f["type"] != "interface_recorded_down" for f in client.get(f"/runs/{run}/findings").json())


def test_invalid_assumptions_are_rejected(client, make_user, fake):
    files = recorded_down_package("sw1", "GigabitEthernet0/2")
    headers, snapshot, run0, findings = analysed(client, make_user, fake, files)
    finding = next(f for f in findings if f["type"] == "interface_recorded_down")
    bad = client.post(f"/findings/{finding['id']}/candidates", headers=headers,
                      json={"change": {"type": "assume_interface", "asset_id": "sw1", "interface": "GigabitEthernet0/9"}}).json()
    assert bad["validation"] == "rejected" and "Expected exactly one interface record" in bad["validation_notes"][0]


# ---------------------------------------------------------------- a VLAN fault is untouched by the assumption
def test_a_vlan_fault_stays_open_while_the_interface_is_projected():
    vlan = {"id": 2, "type": "missing_vlan", "title": "VLAN missing", "summary": "s", "node": "acc-sw-9", "grouping_key": None,
            "evidence": {"requirement_codes": ["REQ-05"], "sources": ["traffic diagnosis"],
                         "missing_vlan": {"vlan": 217, "trunks": {"acc-sw-9 TenGigabitEthernet1/0/48": "10,20"}}}}
    down = {"id": 1, "type": "interface_recorded_down", "title": "Interface recorded down", "summary": "s", "node": "acc-sw-9",
            "target_interface": "TenGigabitEthernet1/0/7", "grouping_key": None,
            "evidence": {"requirement_codes": ["LINK-3"], "record": {"admin_state": "down", "oper_state": "down", "observed_at": "2026-10-14T09:00:00+03:00"}}}
    projected = {"status": "pass", "coverage": "projected", "kind": "interface", "asset_node": "acc-sw-9", "asset_name": "ACC-SW-9",
                 "interface": "TenGigabitEthernet1/0/7",
                 "detail": {"original_record": {"admin_state": "down", "oper_state": "down", "observed_at": "2026-10-14T09:00:00+03:00", "source": "cmdb"}}}
    v0 = VersionView(number=0, run_id=10, findings=[down, vlan])
    v1 = VersionView(number=1, candidate_id=4, run_id=11, findings=[vlan], results={"LINK-3": projected})
    by_type = {i["type"]: i for i in evaluate_chain([v0, v1])}
    assert by_type["interface_recorded_down"]["status"] == "projected"
    assert by_type["missing_vlan"]["status"] == "open"                                           # the VLAN fault is not repaired
    # keyed like the real finding, so history joins one issue rather than a second, duplicate one
    assert len([i for i in evaluate_chain([v0, v1]) if i["type"] == "interface_recorded_down"]) == 1
