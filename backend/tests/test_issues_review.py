"""W2 review repairs: (1) an issue's flows accumulate across versions, so closure checks EVERY flow it ever
recorded; (2) history comes from each ancestor's latest COMPLETED analysis, and a projected service is surfaced
from the shown version's own results, so it can never disappear. Renamed devices and IDs throughout."""
import pytest
from sqlalchemy import select

from app.models import AnalysisRun, Snapshot
from app.services.issues import evaluate_chain
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_issues import flow, flow_result, n, policy_finding, svc_result, view  # noqa: F401
from tests.test_issues_api import InterfaceAwareBatfish, issues
from tests.test_simulation_api import FileAwareBatfish
from tests.test_twin import BrokenBatfish, simulated
from tests.package_factory import package_files


# ---------------------------------------------------------------- defect 1: forgotten flows -> false closure
def test_a_flow_recorded_in_an_earlier_version_is_never_forgotten(n):
    f1, f2 = flow(n), flow(n, start="host-b", port=n["port"] + 1)
    other = "OTHER-" + n["code"]
    v0 = view(0, [policy_finding(n, 1, n["code"], f1), policy_finding(n, 2, other, f2)])     # the policy blocks BOTH
    v1 = view(1, [policy_finding(n, 3, n["code"], f1)],                                      # v1 only reports f1
              results={n["code"]: flow_result("fail", f1, ["DENIED_OUT"]), other: {"status": "unknown", "coverage": "sample", "detail": {}}},
              candidate=3)
    v2 = view(2, [], results={n["code"]: flow_result("pass", f1, ["ACCEPTED"]),
                              other: flow_result("fail", f2, ["DENIED_OUT"])}, candidate=4)   # f2 is STILL blocked
    [issue] = evaluate_chain([v0, v1, v2])
    assert issue["status"] == "not_confirmed", issue                                          # never "closed"
    assert any("DENIED_OUT" in e for e in issue["evidence"])
    assert sorted(issue["requirement_codes"]) == sorted([n["code"], other])
    v2_ok = view(2, [], results={n["code"]: flow_result("pass", f1, ["ACCEPTED"]),
                                 other: flow_result("pass", f2, ["ACCEPTED"])}, candidate=4)
    [issue] = evaluate_chain([v0, v1, v2_ok])
    assert issue["status"] == "closed" and len(issue["evidence"]) == 2                        # both flows confirmed


# ---------------------------------------------------------------- defect 2: projected services must never vanish
def test_a_projected_service_is_an_issue_even_without_any_history(n):
    v1 = view(1, [], results={n["svc"]: {**svc_result("projected"), "kind": "service", "asset_node": n["asset"], "asset_name": n["asset"].upper()}},
              candidate=4)
    [issue] = evaluate_chain([v1])
    assert issue["type"] == "service_stopped" and issue["status"] == "projected"
    assert issue["key"] == f"service|{n['asset']}|{n['svc']}"                                 # keyed like a real finding
    assert any("pending fresh evidence" in e for e in issue["evidence"])
    assert any("2026-10-14T09:00:00+03:00" in e for e in issue["evidence"])                   # the recorded observation


@pytest.mark.parametrize("asset,service", [("srv-1", "web")])
def test_an_ancestors_failed_reanalysis_does_not_drop_the_projected_service(client, make_user, fake, db_factory, asset, service):
    fake["bf"] = FileAwareBatfish()
    files = package_files()
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False)
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run0 = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    stopped = next(f for f in client.get(f"/runs/{run0}/findings").json() if f["type"] == "service_stopped")
    cid = simulated(client, headers, stopped["id"], {"type": "assume_service", "asset_id": asset, "service": service})
    v1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["version"]
    before = [i for i in issues(client, snapshot)["issues"] if i["type"] == "service_stopped"]
    assert [i["status"] for i in before] == ["projected"]
    # Roll back to v0, re-analyse it with a broken engine (its LATEST attempt fails), then return to v1.
    v0 = client.get(f"/snapshots/{snapshot['id']}/versions").json()[0]
    client.post(f"/versions/{v0['id']}/activate", headers=headers)
    fake["bf"] = BrokenBatfish()
    failed = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    assert client.get(f"/runs/{failed}").json()["status"] == "failed"
    fake["bf"] = FileAwareBatfish()
    client.post(f"/versions/{v1['id']}/activate", headers=headers)
    result = issues(client, snapshot)
    svc = [i for i in result["issues"] if i["type"] == "service_stopped"]
    assert [i["status"] for i in svc] == ["projected"], result                                # still visible
    assert result["history_gaps"] == [] and any("v0" in note and f"run #{failed}" in note for note in result["history_notes"])
