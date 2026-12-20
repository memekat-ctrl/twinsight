"""Simulation Lab end to end with a Batfish stand-in that reacts to the files it is given."""
import hashlib
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.models import Snapshot
from app.services.simulation import categorize
from tests.conftest import PASSWORD
from tests.test_analysis_api import FakeBatfish, fake, sign_in_and_upload  # noqa: F401
from tests.package_factory import package_files

SHUT_SW1 = "hostname SW1\n!\ninterface GigabitEthernet0/1\n switchport mode access\n!\ninterface GigabitEthernet0/2\n switchport mode access\n shutdown\n!\nend\n"


class FileAwareBatfish(FakeBatfish):
    """REQ-01 succeeds only if SW1 Gi0/2 is not shut down in the files actually loaded."""

    def load_snapshot(self, network, snapshot, network_dir):
        super().load_snapshot(network, snapshot, network_dir)
        self.sw1 = (Path(network_dir) / "configs" / "sw1.cfg").read_text()

    def reachability(self, src, dst, start, protocol, port):
        disposition = "NEIGHBOR_UNREACHABLE" if "\n shutdown" in self.sw1 else "ACCEPTED"
        return [{"disposition": disposition, "hops": [], "text": disposition}]


def shut_package():
    files = package_files()
    files["package/network/configs/sw1.cfg"] = SHUT_SW1
    return files


def analysed(client, make_user, fake, files, email="analyst@example.com"):
    fake["bf"] = FileAwareBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, email, files=files)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    findings = client.get(f"/runs/{run_id}/findings").json()
    return headers, snapshot, run_id, findings


NO_SHUT = {"type": "no_shutdown", "device": "sw1", "interface": "GigabitEthernet0/2"}


def test_verified_fix_on_a_copy(client, make_user, fake, settings, db_factory):
    headers, snapshot, run_id, [finding] = analysed(client, make_user, fake, shut_package())
    stored = db_factory().scalar(select(Snapshot))
    original = Path(settings.data_dir) / stored.storage_path / "network" / "configs" / "sw1.cfg"
    before_hash = hashlib.sha256(original.read_bytes()).hexdigest()

    candidate = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": NO_SHUT}).json()
    assert candidate["validation"] == "valid" and candidate["base_run_id"] == run_id
    [changed] = candidate["changed_files"]
    assert changed["file"] == "network/configs/sw1.cfg" and "- shutdown" in changed["diff"] and "+ no shutdown" in changed["diff"]

    run = client.post(f"/candidates/{candidate['id']}/simulate", headers=headers).json()
    assert run["status"] == "queued"
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["candidate_run"]["status"] == "done" and view["result_state"] == "verified"
    comparison = view["comparison"]
    assert comparison["verdict"] == "fix_works" and comparison["groups"]["fixed"] == ["REQ-01"]
    assert comparison["base_run_id"] == run_id

    assert hashlib.sha256(original.read_bytes()).hexdigest() == before_hash  # original untouched
    assert client.get(f"/runs/{run_id}/findings").json()[0]["review_status"] == "open"  # never auto-resolved


def test_rejected_change_writes_nothing_and_cannot_run(client, make_user, fake, settings):
    headers, _, _, [finding] = analysed(client, make_user, fake, shut_package())
    bad = dict(NO_SHUT, interface="GigabitEthernet0/9")
    candidate = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": bad}).json()
    assert candidate["validation"] == "rejected" and "does not exist" in candidate["validation_notes"][0]
    assert candidate["changed_files"] == []
    assert not (Path(settings.data_dir) / "candidates").exists()
    assert client.post(f"/candidates/{candidate['id']}/simulate", headers=headers).status_code == 409


def test_malformed_change_is_refused_before_anything(client, make_user, fake):
    headers, _, _, [finding] = analysed(client, make_user, fake, shut_package())
    for change in ({"type": "rm_rf"}, {"type": "static_route", "device": "sw1", "network": "nonsense", "gateway": "1.2.3.4"},
                   {"type": "trunk_vlan", "device": "sw1", "interface": "Gi0/1", "vlan": 5000}):
        assert client.post(f"/findings/{finding['id']}/candidates", headers=headers,
                           json={"change": change}).status_code == 422


def test_assumed_service_restart_is_projected(client, make_user, fake):
    files = package_files()
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False)
    headers, _, _, [finding] = analysed(client, make_user, fake, files)
    assert finding["type"] == "service_stopped"
    change = {"type": "assume_service", "asset_id": "srv-1", "service": "web"}
    candidate = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": change}).json()
    assert candidate["validation"] == "valid" and "ASSUMED" in candidate["changed_files"][0]["diff"]
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["result_state"] == "projected" and view["comparison"]["groups"]["fixed"] == ["SVC-01"]
    assert "PROJECTED" in view["comparison"]["note"]


def test_export_report_and_diff(client, make_user, fake):
    headers, _, _, [finding] = analysed(client, make_user, fake, shut_package())
    cid = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": NO_SHUT}).json()["id"]
    client.post(f"/candidates/{cid}/simulate", headers=headers)
    report = client.get(f"/candidates/{cid}/export?format=report")
    assert report.status_code == 200 and "attachment" in report.headers["content-disposition"]
    text = report.text
    assert "Candidate only: nothing is applied to any device" in text and "Result: Fix works for the tested requirements" in text
    assert "| REQ-01 (selected fault) | Fail | Pass | Fixed (was failing) |" in text and "+ no shutdown" in text
    assert "Re-enable interface GigabitEthernet0/2 on sw1 (no shutdown)" in text          # plain words, not the change JSON
    assert "```json" not in text and "Batfish" not in text and "DENIED_OUT" not in text
    assert "+ no shutdown" in client.get(f"/candidates/{cid}/export?format=diff").text
    assert client.get(f"/candidates/{cid}").json()["exported_at"] is not None


def test_candidates_are_private_and_need_csrf(client, make_user, fake):
    headers, _, _, [finding] = analysed(client, make_user, fake, shut_package(), "alice@example.com")
    assert client.post(f"/findings/{finding['id']}/candidates", json={"change": NO_SHUT}).status_code == 403
    cid = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": NO_SHUT}).json()["id"]
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    bob = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    assert client.get(f"/candidates/{cid}").status_code == 404
    assert client.post(f"/candidates/{cid}/simulate", headers=bob).status_code == 404
    assert client.get(f"/candidates/{cid}/export").status_code == 404
    assert client.post(f"/findings/{finding['id']}/candidates", headers=bob, json={"change": NO_SHUT}).status_code == 404


@pytest.mark.parametrize("before,after,group", [
    ("fail", "pass", "fixed"), ("fail", "fail", "still_failing"), ("pass", "fail", "newly_failing"),
    ("pass", "unknown", "newly_unknown"), ("pass", "pass", "unchanged"), ("unknown", "pass", "now_passing_was_unknown")])
def test_categorize(before, after, group):
    rows, groups = categorize({"REQ-01": before}, {"REQ-01": after}, ["REQ-01"])
    assert groups[group] == ["REQ-01"] and rows[0]["target"] is True


def test_a_finished_simulation_never_replaces_the_original_results(client, make_user, fake):
    """Regression (27 Oct): after a successful simulation and a page refresh, Home, Alerts, the header and
    Network showed the candidate run (0 findings) as if the snapshot were fixed."""
    headers, snapshot, run_id, [finding] = analysed(client, make_user, fake, shut_package())
    candidate = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": NO_SHUT}).json()
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    cand_run = client.get(f"/candidates/{candidate['id']}").json()["candidate_run"]["id"]
    assert cand_run > run_id  # the candidate run is newer, done, and has no findings

    # "Refresh": every page asks again from scratch.
    overview = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert overview["results_run"]["id"] == run_id and overview["latest_run"]["id"] == run_id
    assert overview["findings"]["open"] == 1 and overview["runs_total"] == 1
    topology = client.get(f"/snapshots/{snapshot['id']}/topology").json()
    assert topology["markers_run"]["id"] == run_id and topology["markers"]  # Network: the fault is still marked

    # Simulation Lab still has the candidate, its base run and its own run, by id.
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["base_run_id"] == run_id and view["comparison"]["verdict"] == "fix_works"
    assert client.get(f"/snapshots/{snapshot['id']}/topology?run_id={cand_run}").json()["markers_run"]["id"] == cand_run
    assert client.get(f"/runs/{run_id}/findings").json()[0]["id"] == finding["id"]
    # The run history still lists both, so nothing is hidden.
    assert {r["id"] for r in client.get(f"/snapshots/{snapshot['id']}/runs").json()} == {run_id, cand_run}
