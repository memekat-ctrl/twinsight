"""Simulation Lab redesign (backend): verdicts never promote a configuration concern to a proven fault, projected
targets are never "fix works", other candidates' improvements are labels from the same base run's latest completed
attempts only, and a concern that became the effective rule says so."""
import pytest
from sqlalchemy import select

from app.models import AnalysisRun, Candidate
from app.services.issues import confirm
from app.services.simulation import VERDICTS, assess, compare, finding_class
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_masked import FW, SQL, view_with
from tests.test_simulation_api import FileAwareBatfish, analysed, shut_package, NO_SHUT
from tests.test_twin import simulated

GROUPS = {g: [] for g in ("fixed", "now_passing_was_unknown", "still_failing", "newly_failing", "now_failing_was_unknown",
                          "newly_unknown", "now_unknown_was_failing", "unchanged")}


def groups(**kw):
    return {**GROUPS, **kw}


@pytest.mark.parametrize("code,other", [("REQ-05", "REQ-09"), ("ACC-713", "DENY-44")])
def test_verdict_classes(code, other):
    after = {code: "pass", other: "pass"}
    plain = assess(groups(fixed=[code]), [], [code], after, {})
    assert plain["verdict"] == "fix_works" and plain["target_result"] == "pass"
    # a new configuration concern is not a proven outcome: review, not "side effects", never "fix works"
    concern = {"id": 9, "type": "policy_order_concern", "class": "concern"}
    reviewed = assess(groups(fixed=[code]), [concern], [code], after, {})
    assert reviewed["verdict"] == "fix_needs_review" and reviewed["new_concerns"] == [concern] and reviewed["new_faults"] == []
    gap = {"id": 10, "type": "missing_vlan", "class": "static_gap"}
    assert assess(groups(fixed=[code]), [gap], [code], after, {})["verdict"] == "fix_needs_review"
    # a traffic-established fault IS a side effect, so is a regression
    fault = {"id": 11, "type": "policy_deny", "class": "fault"}
    assert assess(groups(fixed=[code]), [fault], [code], after, {})["verdict"] == "fix_has_side_effects"
    assert assess(groups(fixed=[code], newly_unknown=[other]), [], [code], after, {})["verdict"] == "fix_has_side_effects"
    assert assess(groups(fixed=[code], now_failing_was_unknown=[other]), [], [code], after, {})["verdict"] == "fix_has_side_effects"
    # the target still failing is incomplete whatever else happened
    incomplete = assess(groups(still_failing=[code]), [], [code], {code: "fail"}, {})
    assert incomplete["verdict"] == "fix_incomplete" and incomplete["target_result"] == "fail"
    assert assess(groups(), [], [code], {code: "unknown"}, {})["target_result"] == "unknown"
    assert set(v for v in (plain["verdict"], reviewed["verdict"], incomplete["verdict"])) <= set(VERDICTS)


@pytest.mark.parametrize("code", ["SVC-01", "CHK-SVC-9"])
def test_a_projected_target_is_never_fix_works(code):
    assessed = assess(groups(fixed=[code]), [], [code], {code: "pass"}, {code: "projected"})
    assert assessed["verdict"] == "fix_needs_review" and assessed["target_result"] == "projected"
    assert assessed["target_projected"] == [code]


def test_finding_classes_follow_the_evidence_not_the_type_alone():
    assert finding_class("policy_order_concern", {}) == "concern"
    assert finding_class("missing_vlan", {"sources": ["static VLAN-path check"]}) == "static_gap"
    assert finding_class("missing_vlan", {"sources": ["static VLAN-path check", "traffic diagnosis"]}) == "fault"
    assert finding_class("missing_vlan", {}) == "fault"
    assert finding_class("service_stopped", {}) == "recorded"
    assert finding_class("policy_deny", {"source": "whatever"}) == "fault"


def test_a_concern_that_became_the_effective_rule_is_named_not_resolved():
    subject = {"device": "core-fw-2", "effective": "77", "later": "78", "expected": "allow",
               "flows": [{**SQL, "in_iface": "v314", "out_iface": "v909", "text": "APP-NODE → DB-NODE TCP/1433"}]}
    without_77 = FW.replace('    edit 77\n', '    edit 77\n        set status disable\n')
    state, evidence = confirm("policy_order_concern", subject, view_with(without_77))
    assert state == "not_confirmed"
    assert "Policy 78 is now the FIRST policy matching" in evidence[0] and "not a resolution" in evidence[0]
    assert "decided by the analysis" in evidence[0]


def _two_candidates(client, make_user, fake):
    """One run with a shut port (REQ-01 fails) and a stopped service (SVC-01 fails): two unrelated findings."""
    files = shut_package()
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False)
    headers, snapshot, run_id, findings = analysed(client, make_user, fake, files)
    port = next(f for f in findings if f["type"] != "service_stopped")
    service = next(f for f in findings if f["type"] == "service_stopped")
    good = simulated(client, headers, port["id"], NO_SHUT)                                   # fixes REQ-01 (verified)
    assumed = simulated(client, headers, service["id"], {"type": "assume_service", "asset_id": "srv-1", "service": "web"})
    return headers, snapshot, run_id, port, good, assumed


def test_another_candidates_improvement_is_a_label_only(client, make_user, fake):
    headers, snapshot, run_id, port, good, assumed = _two_candidates(client, make_user, fake)
    mine = client.get(f"/candidates/{good}").json()["comparison"]
    assert mine["verdict"] == "fix_works" and mine["target_result"] == "pass"
    [label] = mine["elsewhere"]
    assert label["code"] == "SVC-01" and label["candidate_id"] == assumed and label["projected"] is True
    assert label["label"] == f"Projected pass by candidate #{assumed} — not included here"
    assert "SVC-01" in mine["groups"]["still_failing"]                     # the label changed nothing in the rows
    theirs = client.get(f"/candidates/{assumed}").json()["comparison"]
    assert theirs["verdict"] == "fix_needs_review" and theirs["target_result"] == "projected"
    [label] = theirs["elsewhere"]
    assert label["code"] == "REQ-01" and label["candidate_id"] == good and label["change"] == "fixed" and label["projected"] is False
    assert label["label"] == f"Fixed by candidate #{good} — not included here"


def test_elsewhere_uses_the_other_candidates_latest_attempt_only(client, make_user, fake, db_factory):
    headers, snapshot, run_id, port, good, assumed = _two_candidates(client, make_user, fake)
    with db_factory() as db:
        cand = db.get(Candidate, good)
        for status in ("running", "failed"):
            db.add(AnalysisRun(snapshot_id=cand.snapshot_id, candidate_id=good, kind="candidate", status=status, started_by=1,
                               version_id=None, batfish_network="n", batfish_snapshot="c"))
            db.commit()
            comparison = compare(db, db.get(Candidate, assumed))
            assert comparison is not None and comparison["elsewhere"] == [], status   # no older success substituted
            assert comparison["verdict"] == "fix_needs_review"                        # and the verdict is untouched


def test_elsewhere_never_crosses_base_runs(client, make_user, fake):
    headers, snapshot, run_id, port, good, assumed = _two_candidates(client, make_user, fake)
    rerun = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    service = next(f for f in client.get(f"/runs/{rerun}/findings").json() if f["type"] == "service_stopped")
    later = simulated(client, headers, service["id"], {"type": "assume_service", "asset_id": "srv-1", "service": "web"})
    comparison = client.get(f"/candidates/{later}").json()["comparison"]
    assert comparison is not None and comparison["elsewhere"] == []          # `good` was built on another base run
