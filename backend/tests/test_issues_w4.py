"""W4: each issue carries its per-version history along the SELECTED version's ancestry (never other branches or
unapplied simulations), references stay usable after closure, and the overview exposes tracked issue counts apart from
the per-run finding counts."""
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_issues_api import TWO_SHUT, finding, issues, no_shut, start
from tests.test_twin import simulated


def test_history_follows_the_ancestry_and_keeps_references(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    f0 = finding(client, run0, "port_shutdown")
    cid = simulated(client, headers, f0["id"], no_shut("GigabitEthernet0/2"))
    other = simulated(client, headers, f0["id"], no_shut("GigabitEthernet0/1"))     # an UNAPPLIED simulation
    run1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["run"]["id"]
    report = issues(client, snapshot)
    closed = next(i for i in report["issues"] if i["status"] == "closed")
    assert closed["closed_in"] == {"version": 1, "candidate_id": cid}
    assert [h["version"] for h in closed["history"]] == [0, 1]
    assert closed["history"][0] == {"version": 0, "run_id": run0, "candidate_id": None, "status": "open", "finding_ids": [f0["id"]], "evidence": []}
    assert closed["history"][1]["run_id"] == run1 and closed["history"][1]["candidate_id"] == cid and closed["history"][1]["status"] == "closed"
    assert closed["history"][1]["evidence"] and closed["history"][1]["finding_ids"] == []
    assert closed["last_seen"] == {"version": 0, "run_id": run0, "finding_ids": [f0["id"]]}   # the link survives closure
    assert not any(h.get("candidate_id") == other for i in report["issues"] for h in i["history"])   # never the unapplied one


def test_history_excludes_other_branches_after_rollback(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    f0 = finding(client, run0, "port_shutdown")["id"]
    c1 = simulated(client, headers, f0, no_shut("GigabitEthernet0/2"))
    client.post(f"/candidates/{c1}/apply", headers=headers)                        # v1 (branch A)
    v0 = client.get(f"/snapshots/{snapshot['id']}/versions").json()[0]
    client.post(f"/versions/{v0['id']}/activate", headers=headers)                 # back to v0
    c2 = simulated(client, headers, f0, no_shut("GigabitEthernet0/1"))
    client.post(f"/candidates/{c2}/apply", headers=headers)                        # v2 (branch B, parent v0)
    report = issues(client, snapshot)
    for i in report["issues"]:
        assert [h["version"] for h in i["history"]] in ([0, 2], [2]) and not any(h["version"] == 1 for h in i["history"])
    assert not any(h.get("candidate_id") == c1 for i in report["issues"] for h in i["history"])


def test_overview_exposes_tracked_issue_counts_apart_from_finding_counts(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    client.post(f"/candidates/{cid}/apply", headers=headers)
    o = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert o["active_version"]["issues"] == issues(client, snapshot)["counts"]
    assert o["active_version"]["issues"]["closed"] >= 1 and o["active_version"]["issues"]["open"] >= 1
    assert "projected" in o["active_version"]["issues"] and o["findings"]["open"] >= 1   # both kinds, separately
