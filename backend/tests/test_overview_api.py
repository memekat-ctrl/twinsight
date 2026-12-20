"""The overview names which runs it uses and never mixes results between runs."""
from app.core.security import CSRF_COOKIE, CSRF_HEADER
from tests.conftest import PASSWORD
from tests.test_analysis_api import DenyingBatfish, FakeBatfish, fake, sign_in_and_upload  # noqa: F401


def test_overview_before_any_analysis(client, make_user, fake):
    _, snapshot = sign_in_and_upload(client, make_user)
    o = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert o["snapshot"]["name"] == "Test package" and o["package_check"]["result"] == "ready"
    assert o["package_check"]["summary"]["cables"] == 2 and o["package_check"]["errors"] == 0
    assert o["latest_run"] is None and o["results_run"] is None and o["runs_total"] == 0
    assert o["requirements"] is None and o["findings"] is None and o["note"]


def test_overview_counts_come_from_the_completed_run(client, make_user, fake):
    fake["bf"] = DenyingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    o = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert o["latest_run"]["id"] == o["results_run"]["id"] == run_id
    assert o["results_run"]["parse_gate"]["gate"] == "passed"
    assert o["requirements"]["total"] == {"pass": 2, "fail": 1, "unknown": 0}
    assert o["requirements"]["by_kind"]["access"] == {"pass": 0, "fail": 1, "unknown": 0}
    assert o["requirements"]["coverage"] == {"recorded": 2, "sample": 1}
    assert o["findings"]["total"] == 1 and o["findings"]["open"] == 1
    assert o["findings"]["by_type"] == {"policy_deny": 1}
    assert o["findings"]["latest"][0]["requirement_codes"] == ["REQ-01"]


def test_a_failed_later_run_means_no_current_results(client, make_user, fake):
    """The version's LATEST attempt decides: after a failed re-analysis there are no current results (the earlier
    completed run is not presented as current), and the state says verification is unavailable."""
    fake["bf"] = DenyingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user)
    client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers)
    fake["bf"] = FakeBatfish(fail=True)
    failed_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    o = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert o["latest_run"]["id"] == failed_id and o["latest_run"]["status"] == "failed"
    assert o["results_run"] is None and o["findings"] is None and o["requirements"] is None
    assert o["active_version"]["state"] == "verification_unavailable" and o["active_version"]["counts"] is None
    assert o["runs_total"] == 2


def test_overview_is_private(client, make_user, fake):
    _, snapshot = sign_in_and_upload(client, make_user, "alice@example.com")
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    assert client.get(f"/snapshots/{snapshot['id']}/overview").status_code == 404
