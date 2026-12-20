"""Phase 2: one evidence foundation for a tested flow. The Network page and the path AI receive the same
requirement verdicts, related findings and dated records, and an AI answer may not ignore or contradict a
non-policy diagnosis (the reported missing-route case)."""
import json

import pytest

from app.api.ai import get_llm_factory
from app.main import app
from app.models import Finding
from app.services.ai_path import check_against_diagnosis
from tests.test_ai import FakeLLM
from tests.test_analysis_api import DenyingBatfish, FakeBatfish, fake, sign_in_and_upload  # noqa: F401
from tests.test_topology_api import PATH, analysed


def test_a_denied_required_flow_returns_its_verdict_and_diagnosis(client, make_user, fake):
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    result = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()
    assert result["outcome"] == "failed"
    [req] = result["requirements"]
    assert (req["code"], req["expected"], req["met"]) == ("REQ-01", "allow", False)        # the requirement verdict
    [finding] = [f for f in result["related_findings"] if f["relation"] == "same flow"]
    assert finding["type"] == "policy_deny" and any("policy 7" in d for d in finding["details"])  # the diagnosed cause
    assert any(r["asset_id"] == "srv-1" and r["kind"] == "service" for r in result["records"])  # dated record


def test_the_verdict_follows_the_requirement_not_the_colour(client, make_user, fake):
    headers, _, run_id = analysed(client, make_user, fake, FakeBatfish())
    result = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()
    assert result["outcome"] == "accepted" and result["requirements"][0]["met"] is True
    from app.services.flow_evidence import verdict
    assert verdict("deny", "accepted") is False and verdict("deny", "failed") is True and verdict("allow", "unknown") is None


def test_a_stopped_service_at_an_endpoint_is_related_with_its_record(client, make_user, fake, db_factory):
    headers, _, run_id = analysed(client, make_user, fake, FakeBatfish())
    session = db_factory()
    session.add(Finding(run_id=run_id, type="service_stopped", title="Service recorded as not running",
                        summary="SVC-01: web on SRV-1 recorded stopped.", grouping_key=None, review_status="open",
                        asset_id=None, evidence={"record": {"state": "stopped", "observed_at": "2026-10-14T09:00:00+03:00"}}))
    session.commit()
    from app.models import Asset
    srv = session.query(Asset).filter_by(asset_key="srv-1").one()
    f = session.query(Finding).filter_by(run_id=run_id, type="service_stopped").one()
    f.asset_id = srv.id
    session.commit()
    result = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()
    related = [x for x in result["related_findings"] if x["type"] == "service_stopped"]
    assert related and related[0]["relation"] == "recorded at an endpoint of this flow"
    assert any(d.startswith("recorded state=stopped") for d in related[0]["details"])


def test_the_path_ai_receives_the_same_evidence(client, make_user, fake):
    llm = FakeLLM("1. Result: blocked.\n2. Deciding evidence: fw1 policy 7.\n3. Limits: none.")
    app.dependency_overrides[get_llm_factory] = lambda: (lambda settings: llm)
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    client.post(f"/runs/{run_id}/paths/explain", headers=headers, json={**PATH, "kind": "explanation"})
    prompt = llm.calls[0]["messages"][1]["content"]
    assert "REQUIREMENT VERDICT: REQ-01 expects 'allow'" in prompt and "this outcome VIOLATES it" in prompt
    assert "DIAGNOSED FOR THIS FLOW (this exact flow, in this run): [policy_deny]" in prompt
    assert "RECORDED OBSERVATION (not live state): srv-1 service web" in prompt


# ---------------------------------------------------------------- the reported case: a missing route
ROUTE = {"related_findings": [{"type": "missing_route", "relation": "same flow", "summary": "s", "details": []}]}


@pytest.mark.parametrize("kind,reply,flagged", [
    ("remediation", "1. Review: check.\n2. Candidate change: add a permit rule on P-FW for this flow.\n3. Verification: retest.", "firewall policy change"),
    ("remediation", "1. Review: check.\n2. Candidate change: change policy 40's action to accept.\n3. Verification: retest.", "firewall policy change"),
    ("explanation", "1. Result: blocked.\n2. Deciding evidence: DENIED_OUT at P-FW.\n3. Limits: none.", "does not mention the cause"),
])
def test_answers_may_not_ignore_or_contradict_a_routing_diagnosis(kind, reply, flagged):
    assert any(flagged in p for p in check_against_diagnosis(kind, reply, ROUTE))


def test_an_answer_using_the_diagnosis_passes():
    reply = ("1. Review: P-FW has no specific route to 10.10.30.0/24, so it used its default route out port1.\n"
             "2. Candidate change: add a static route to 10.10.30.0/24 via the internal firewall.\n3. Verification: retest the path.")
    assert check_against_diagnosis("remediation", reply, ROUTE) == []


BOTH = {"related_findings": ROUTE["related_findings"] + [{"type": "policy_deny", "relation": "same flow", "summary": "s", "details": []}]}


def test_routing_and_policy_both_apply_policy_advice_is_fine_but_the_route_must_be_acknowledged():
    policy_only = "1. Review: x.\n2. Candidate change: change policy 40's action to accept.\n3. Verification: y."
    problems = check_against_diagnosis("remediation", policy_only, BOTH)
    assert problems and all("does not mention the cause" in p for p in problems)          # no early return any more
    both = "1. Review: the missing route and policy 40.\n2. Candidate change: add the route, then change policy 40's action to accept.\n3. Verification: y."
    assert check_against_diagnosis("remediation", both, BOTH) == []



# ---------------------------------------------------------------- review, 27 Oct: exact flows only
def _finding(db_factory, run_id, asset_key=None, **fields):
    from app.models import Asset
    session = db_factory()
    asset = session.query(Asset).filter_by(asset_key=asset_key).first() if asset_key else None
    session.add(Finding(run_id=run_id, grouping_key=None, review_status="open", asset_id=asset.id if asset else None, **fields))
    session.commit()


def test_same_endpoints_but_a_different_service_is_not_the_same_flow(client, make_user, fake, db_factory):
    headers, _, run_id = analysed(client, make_user, fake, FakeBatfish())
    _finding(db_factory, run_id, type="missing_route", title="Route missing", summary="8443 traffic has no route.",
             evidence={"flow": {"src": "10.0.10.10", "dst": "10.0.10.20", "protocol": "TCP", "port": 8443}})
    result = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()      # PATH tests TCP/443
    assert not [f for f in result["related_findings"] if f["relation"] == "same flow"]
    from app.services.flow_evidence import same_flow
    base = {"src": "10.0.10.10", "dst": "10.0.10.20", "protocol": "TCP", "port": 443}
    assert same_flow(base, dict(base)) and not same_flow(base, {**base, "port": 22}) and not same_flow(base, {**base, "protocol": "UDP"})
    assert not same_flow({**base, "start": "pc-a"}, {**base, "start": "@enter(fw1[vlan10])"})


def test_a_route_finding_on_a_device_of_the_path_stays_context_for_unrelated_traffic(client, make_user, fake, db_factory, settings):
    """P-FW's missing APP-subnet route must not become the cause of unrelated traffic that also crosses P-FW."""
    from app.models import AnalysisRun
    from app.services.flow_evidence import flow_evidence
    headers, _, run_id = analysed(client, make_user, fake, FakeBatfish())
    _finding(db_factory, run_id, asset_key="sw1", type="missing_route", title="Route missing",
             summary="No route to the APP subnet.", evidence={"flow": {"src": "10.9.9.9", "dst": "10.10.30.10", "protocol": "TCP", "port": 8443}})
    session = db_factory()
    tested = {"flow": {"source": {"id": "pc-a", "ip": "10.0.10.10"}, "destination": {"id": "srv-1", "ip": "10.0.10.20"},
                       "protocol": "TCP", "port": 443, "start": "pc-a"},
              "outcome": "failed", "hops": [{"node": "pc-a"}, {"node": "sw1"}, {"node": "srv-1"}]}   # crosses the same device
    result = flow_evidence(session, settings, session.get(AnalysisRun, run_id), tested)
    [ctx] = [f for f in result["related_findings"] if f["type"] == "missing_route"]
    assert ctx["relation"] == "at a device on this path (context only)"
    advice = "1. Review: check.\n2. Candidate change: add a permit rule for this flow.\n3. Verification: retest."
    assert check_against_diagnosis("remediation", advice, {"related_findings": [ctx]}) == []   # never enforced as the cause
    from app.services.flow_evidence import evidence_lines
    line = [l for l in evidence_lines(result) if "missing_route" in l][0]
    assert line.startswith("RELATED CONTEXT (at a device on this path (context only); NOT established as this flow's cause)")
