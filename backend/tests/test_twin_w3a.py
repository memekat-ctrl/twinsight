"""W3a: version comparison, simulation issue statuses (never the twin's), the active version's state and
separated pass counts, and privacy of the new endpoints."""
import pytest

from tests.package_factory import package_files
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_issues_api import TWO_SHUT, finding, issues, no_shut, start
from tests.test_simulation_api import FileAwareBatfish
from tests.test_twin import BrokenBatfish, simulated


def versions(client, snapshot):
    return {v["number"]: v for v in client.get(f"/snapshots/{snapshot['id']}/versions").json()}


def compare(client, snapshot, a, b):
    r = client.get(f"/snapshots/{snapshot['id']}/versions/compare?from={a}&to={b}")
    assert r.status_code == 200, r.text
    return r.json()


def test_simulation_issues_explain_a_repair_that_reveals_the_next_fault_without_touching_the_twin(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    twin_before = issues(client, snapshot)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    sim = client.get(f"/candidates/{cid}/issues").json()
    assert sim["simulated"] is True and sim["applied"] is False and sim["base_version"]["number"] == 0
    assert "not applied" in sim["note"] and "not the twin's" in sim["note"]
    closed = [i for i in sim["issues"] if i["status"] == "closed"]
    revealed = [i for i in sim["issues"] if i["status"] == "open"]
    assert [i["type"] for i in closed] == ["port_shutdown"]
    assert closed[0]["closed_in"] == {"version": None, "candidate_id": cid, "simulated": True}
    assert revealed and all(i.get("revealed_by_simulation") is True and i["revealed_in"] is None for i in revealed)
    assert issues(client, snapshot) == twin_before                      # the active twin's statuses are untouched


def test_simulation_issues_keep_not_confirmed_and_projected_visible(client, make_user, fake):
    fake["bf"] = FileAwareBatfish()
    files = package_files()
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False)
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run0 = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    cid = simulated(client, headers, finding(client, run0, "service_stopped")["id"],
                    {"type": "assume_service", "asset_id": "srv-1", "service": "web"})
    sim = client.get(f"/candidates/{cid}/issues").json()
    svc = [i for i in sim["issues"] if i["type"] == "service_stopped"]
    assert [i["status"] for i in svc] == ["projected"] and sim["counts"]["projected"] == 1
    assert [i["status"] for i in issues(client, snapshot)["issues"] if i["type"] == "service_stopped"] == ["open"]  # twin unchanged


def test_overview_states_and_counts_keep_projected_passes_separate(client, make_user, fake):
    fake["bf"] = FileAwareBatfish()
    files = package_files()
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False)
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run0 = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    v = client.get(f"/snapshots/{snapshot['id']}/overview").json()["active_version"]
    assert v["state"] == "ready" and v["counts"]["projected_passes"] == 0 and v["counts"]["failed"] == 1
    cid = simulated(client, headers, finding(client, run0, "service_stopped")["id"],
                    {"type": "assume_service", "asset_id": "srv-1", "service": "web"})
    client.post(f"/candidates/{cid}/apply", headers=headers)
    v = client.get(f"/snapshots/{snapshot['id']}/overview").json()["active_version"]
    assert v["number"] == 1 and v["state"] == "ready"
    assert v["counts"] == {"passed": 2, "projected_passes": 1, "failed": 0, "unknown": 0}   # "2 passed · 1 projected pass"


def test_version_comparison_identifies_versions_runs_and_the_diff(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    run1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["run"]["id"]
    vs = versions(client, snapshot)
    c = compare(client, snapshot, vs[0]["id"], vs[1]["id"])
    assert (c["from"]["version"]["number"], c["from"]["run"]["id"], c["from"]["state"]) == (0, run0, "ready")
    assert (c["to"]["version"]["number"], c["to"]["run"]["id"], c["to"]["state"]) == (1, run1, "ready")
    assert [f["file"] for f in c["files"]] == ["network/configs/sw1.cfg"] and "+ no shutdown" in c["files"][0]["diff"]
    assert c["requirements"] and c["groups"]["still_failing"] == ["REQ-01"] and c["note"] is None
    assert c["from"]["counts"]["failed"] == 1 and c["to"]["counts"]["projected_passes"] == 0


def test_version_comparison_never_substitutes_older_results_for_an_unverified_version(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    fake["bf"] = BrokenBatfish()
    client.post(f"/candidates/{cid}/apply", headers=headers)              # v1's only analysis fails
    vs = versions(client, snapshot)
    c = compare(client, snapshot, vs[0]["id"], vs[1]["id"])
    assert c["to"]["state"] == "verification_unavailable" and c["to"]["run"]["status"] == "failed" and c["to"]["counts"] is None
    assert c["requirements"] is None and c["groups"] is None
    assert "v1 (verification unavailable)" in c["note"] and "Older results are not used" in c["note"]
    assert [f["file"] for f in c["files"]] == ["network/configs/sw1.cfg"]  # the configuration diff is still available


def test_the_new_endpoints_are_private(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT, email="alice@example.com")
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    vs = versions(client, snapshot)
    client.cookies.clear()
    fake["bf"] = FileAwareBatfish()
    _, bobs = sign_in_and_upload(client, make_user, "bob@example.com")   # Bob: his own snapshot, Alice's ids
    assert client.get(f"/candidates/{cid}/issues").status_code == 404
    assert client.get(f"/snapshots/{snapshot['id']}/versions/compare?from={vs[0]['id']}&to={vs[0]['id']}").status_code == 404
    assert client.get(f"/snapshots/{bobs['id']}/versions/compare?from={vs[0]['id']}&to={vs[0]['id']}").status_code == 404


# ---------------------------------------------------------------- review fix 1: no older results while unverified
from sqlalchemy import select  # noqa: E402

from app.models import AnalysisRun, Snapshot  # noqa: E402


@pytest.mark.parametrize("status,state", [("queued", "updating"), ("running", "updating"), ("failed", "verification_unavailable"),
                                          ("blocked", "verification_unavailable")])
def test_no_current_results_or_counts_while_the_latest_attempt_is_not_done(client, make_user, fake, db_factory, status, state):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    before = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert before["results_run"]["id"] == run0 and before["active_version"]["counts"] is not None
    with db_factory() as db:                                     # a later attempt of the SAME version, not completed
        done = db.get(AnalysisRun, run0)
        db.add(AnalysisRun(snapshot_id=snapshot["id"], kind="original", status=status, started_by=done.started_by,
                           version_id=done.version_id, batfish_network="x", batfish_snapshot="original"))
        db.commit()
    o = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert o["latest_run"]["status"] == status
    assert o["results_run"] is None and o["requirements"] is None and o["findings"] is None
    assert o["active_version"]["state"] == state and o["active_version"]["counts"] is None
    # the default (results) run for Network/Inventory follows the same rule
    assert client.get(f"/snapshots/{snapshot['id']}/topology").json()["markers_run"] is None


# ---------------------------------------------------------------- review fix 2: projected provenance in comparisons
def test_comparisons_keep_each_sides_projected_provenance(client, make_user, fake):
    fake["bf"] = FileAwareBatfish()
    files = package_files()
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False)
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run0 = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    cid = simulated(client, headers, finding(client, run0, "service_stopped")["id"],
                    {"type": "assume_service", "asset_id": "srv-1", "service": "web"})
    row = next(r for r in client.get(f"/candidates/{cid}").json()["comparison"]["requirements"] if r["code"] == "SVC-01")
    assert (row["before"], row["after"]) == ("fail", "pass")
    assert row["after_projected"] is True and row["after_coverage"] == "projected" and row["before_projected"] is False
    client.post(f"/candidates/{cid}/apply", headers=headers)
    vs = versions(client, snapshot)
    c = compare(client, snapshot, vs[0]["id"], vs[1]["id"])
    row = next(r for r in c["requirements"] if r["code"] == "SVC-01")
    assert row["after"] == "pass" and row["after_projected"] is True and row["before_projected"] is False


# ---------------------------------------------------------------- review (v3): a candidate names its snapshot and base version
def test_a_candidate_reports_its_snapshot_and_the_version_it_was_built_on(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    c = client.get(f"/candidates/{cid}").json()
    assert c["snapshot_id"] == snapshot["id"] and c["base_version"]["number"] == 0
    client.post(f"/candidates/{cid}/apply", headers=headers)
    run1 = client.get(f"/snapshots/{snapshot['id']}/overview").json()["results_run"]["id"]
    first = client.get(f"/runs/{run1}/findings").json()[0]["id"]                      # whatever v1 reports
    cid2 = simulated(client, headers, first, no_shut("GigabitEthernet0/1"))
    assert client.get(f"/candidates/{cid2}").json()["base_version"]["number"] == 1
    assert client.get(f"/candidates/{cid}").json()["base_version"]["number"] == 0          # the old one keeps v0
