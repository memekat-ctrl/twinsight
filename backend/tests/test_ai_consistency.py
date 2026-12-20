"""0.3: AI answers are checked against the evidence they were given (manual-test findings, generic rules only).
Device names, policy numbers and dispositions here are deliberately NOT the demo package's."""
import pytest

from app.api.ai import get_llm_factory
from app.main import app
from app.services.ai_path import check_consistency
from tests.test_ai import FakeLLM
from tests.test_analysis_api import DenyingBatfish, fake  # noqa: F401
from tests.test_topology_api import PATH, analysed

POLICY_STEP = {"hops": [{"node": "core-fw-2", "steps": [{"action": "RECEIVED"}, {"action": "PERMITTED"}, {"action": "FORWARDED"}]}],
               "decision": None, "dispositions": ["NEIGHBOR_UNREACHABLE"]}
NO_POLICY_STEP = {"hops": [{"node": "edge-sw-4", "steps": [{"action": "RECEIVED"}, {"action": "FORWARDED"}]}],
                  "decision": None, "dispositions": ["NEIGHBOR_UNREACHABLE"]}
SHUTDOWN = {"related_findings": [{"type": "port_shutdown", "relation": "same flow", "summary": "EDGE-SW-4 Gi0/7 shut down.", "details": []}]}
ROUTE = {"related_findings": [{"type": "missing_route", "relation": "same flow", "summary": "no route on CORE-FW-2", "details": []}]}
NONE = {"related_findings": [], "records": []}


def problems(reply, kind="explanation", lines=("deciding policy 77 (lab-allow)", "interface Gi0/7, vlan 120"), evidence=None, bundle=None):
    return check_consistency(kind, reply, list(lines), evidence or POLICY_STEP, bundle or NONE)


def test_no_policy_claim_is_checked_against_the_trace():
    claim = "No policy action was evaluated; the traffic stopped at EDGE-SW-4."
    assert any("no policy was evaluated" in p for p in problems(claim, evidence=POLICY_STEP))
    assert problems(claim, evidence=NO_POLICY_STEP) == []                          # true when the trace has no policy step


@pytest.mark.parametrize("reply,flagged", [
    ("EDGE-SW-4 Gi0/7 has a physical layer failure.", True),
    ("This points to a cable fault on EDGE-SW-4.", True),
    ("EDGE-SW-4 Gi0/7 is shut down in the uploaded configuration.", False),
])
def test_a_configured_shutdown_is_not_a_physical_fault(reply, flagged):
    assert any("physical" in p for p in problems(reply, bundle=SHUTDOWN)) is flagged
    assert not any("physical" in p for p in problems(reply, bundle=ROUTE))        # only for a diagnosed shutdown


@pytest.mark.parametrize("reply,flagged", [
    ("2. Candidate change: enable Gi0/7 on EDGE-SW-4. This will fix the flow.", True),
    ("2. Candidate change: enable Gi0/7. 3. Verification: this should restore access.", True),
    ("2. Candidate change: enable Gi0/7. 3. Verification: retest every requirement; other faults may remain.", False),
])
def test_a_repair_is_never_promised_to_fix_the_whole_flow(reply, flagged):
    assert any("promises the change" in p for p in problems(reply, kind="remediation")) is flagged
    assert not any("promises the change" in p for p in problems(reply, kind="explanation"))


@pytest.mark.parametrize("reply,lines,flagged", [
    ("The policy number is unavailable.", ["deciding policy 77 (lab-allow)"], True),          # it WAS supplied
    ("It is unknown which policy decided this flow.", ["deciding policy 77 (lab-allow)"], True),
    ("The full rule of policy 77 is not provided.", ["deciding policy 77 (lab-allow)"], False),  # an honest limit
    ("The policy number is unavailable.", ["no policy facts here"], False),                   # really not supplied
])
def test_supplied_facts_are_never_called_unavailable(reply, lines, flagged):
    assert any("is not available, but the facts" in p for p in problems(reply, lines=lines)) is flagged


@pytest.mark.parametrize("reply,flagged", [
    ("3. Verification: confirm the traffic is now DENIED.", True),
    ("3. Verification: confirm it is BLOCKED at CORE-FW-2.", True),
    ("3. Verification: confirm the disposition becomes DENIED_OUT; policy 77's action is DENY.", False),
])
def test_only_real_dispositions_are_used(reply, flagged):
    assert any("as an outcome; use the reported disposition" in p for p in problems(reply)) is flagged


def test_a_stopped_service_gets_a_direct_recommendation():
    stopped = {"related_findings": [{"type": "service_stopped", "relation": "recorded at an endpoint of this flow", "summary": "s", "details": []}],
               "records": [{"kind": "service", "asset_id": "app-node-9", "state": "stopped", "observed_at": "2026-11-01T08:00:00+03:00"}]}
    hedge = "Network access is allowed. If service unavailability is a concern, check the server."
    direct = "Network access is allowed. Check the current state of the service on APP-NODE-9, restore it if needed and collect fresh evidence."
    assert any("hedges about the service" in p for p in problems(hedge, bundle=stopped))
    assert not any("hedges about the service" in p for p in problems(direct, bundle=stopped))
    assert not any("hedges about the service" in p for p in problems(hedge, bundle=NONE))   # no observation: nothing to hedge


def test_the_checks_run_on_real_answers_and_trigger_one_retry(client, make_user, fake):
    bad = "1. Result: blocked. 2. Deciding evidence: fw1 policy 7 DENIED the flow. 3. Limits: none."
    good = ("1. Result: Traffic from PC-A to SRV-1 on TCP/443 is denied. 2. Deciding evidence: fw1 decided it with policy 7 "
            "(block-web); the policy action is DENY and the Batfish disposition is DENIED_OUT. 3. Limits: none.")
    llm = FakeLLM(bad, good)
    app.dependency_overrides[get_llm_factory] = lambda: (lambda settings: llm)
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    answer = client.post(f"/runs/{run_id}/paths/explain", headers=headers, json={**PATH, "kind": "explanation"}).json()
    assert answer["attempts"] == 2 and answer["passed"], answer["problems"]
    retry = llm.calls[1]["messages"][-1]["content"]
    assert "'DENIED' as an outcome" in retry


def test_the_instructions_state_the_rules():
    from app.services.ai_path import SYSTEM
    for rule in ("not a physical, cable or hardware fault", "do not say no policy was evaluated", "never invented words such as DENIED",
                 "every requirement must be retested", "collect fresh evidence"):
        assert rule in SYSTEM



# ---------------------------------------------------------------- review of 0.3: judged per sentence
@pytest.mark.parametrize("reply,flagged", [
    ("An administrative shutdown does not establish a physical fault.", False),        # correct, negated
    ("This is not a hardware problem: Gi0/7 is shut down in the uploaded configuration.", False),
    ("There is no cable fault here; EDGE-SW-4 Gi0/7 is administratively shut down.", False),
    ("EDGE-SW-4 Gi0/7 has a physical layer failure.", True),
    ("It is a cable fault, not a policy issue.", True),                                  # the negation is about something else
    ("The shutdown is fine. EDGE-SW-4 has a hardware fault.", True),                    # negation in another sentence doesn't count
])
def test_physical_fault_claims_respect_negation(reply, flagged):
    assert any("physical, cable or hardware fault" in p for p in problems(reply, bundle=SHUTDOWN)) is flagged


@pytest.mark.parametrize("reply,flagged", [
    ("This will fix the flow. Retest every requirement.", True),                        # the retest is another sentence
    ("Retest every requirement. Enabling Gi0/7 will restore access.", True),
    ("Enabling Gi0/7 should restore REQ-12 if no other fault remains.", False),          # conditional in the same sentence
    ("Enabling Gi0/7 may restore access; retest every requirement.", False),
    ("This will not fix the flow on its own; retest every requirement.", False),        # negated promise
    ("Enabling Gi0/7 will restore access, then retest every requirement.", True),        # retesting is not a condition
    ("This will restore access; retest every requirement afterwards.", True),
    ("This will restore access once the change is applied.", True),                     # "once" is not a condition
    ("Enabling Gi0/7 will restore access if no other fault remains; retest every requirement.", False),  # genuine condition
    ("Enabling Gi0/7 should restore access, but other faults may remain.", False),
    ("This will restore access unless another device also blocks it.", False),
])
def test_repair_promises_are_judged_per_sentence(reply, flagged):
    assert any("promises the change" in p for p in problems(reply, kind="remediation")) is flagged
