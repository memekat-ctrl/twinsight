"""AI explanation / remediation of a tested path: server-side evidence, per-format checks, one retry,
stored apart from chat history and findings."""
import pytest
from sqlalchemy import select

from app.api.ai import get_llm_factory
from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.main import app
from app.models import ChatMessage, PathExplanation
from app.services.ai_path import check_explanation, check_remediation, facts
from app.services.batfish_gateway import BatfishQueryError
from app.services.llm_client import LLMError
from tests.conftest import PASSWORD
from tests.test_ai import FakeLLM
from tests.test_analysis_api import DenyingBatfish, FakeBatfish, fake  # noqa: F401
from tests.test_topology_api import PATH, analysed

EXPLAIN_OK = ("1. Result: Traffic from PC-A to SRV-1 on TCP/443 is denied. "
              "2. Deciding evidence: fw1 decided it with policy 7 (block-web); the policy action is DENY and the Batfish "
              "disposition is DENIED_OUT. 3. Limits: The full rule of policy 7 is not provided.")
REMEDY_OK = ("1. Review: Confirm whether REQ-01 requires PC-A to reach SRV-1 on TCP/443. "
             "2. Candidate change: If REQ-01 requires this access, change policy 7 on fw1 so that it permits this flow. "
             "3. Verification: Re-run the analysis and confirm REQ-01 passes and no other requirement changes.")
BAD = ("1. Result: The traffic is allowed. 2. Deciding evidence: a DENY disposition from 10.9.9.9. "
       "3. Limits: none.")


@pytest.fixture
def llm():
    holder = {"llm": FakeLLM(EXPLAIN_OK)}
    app.dependency_overrides[get_llm_factory] = lambda: (lambda settings: holder["llm"])
    yield holder


def ask(client, headers, run_id, kind="explanation", **extra):
    return client.post(f"/runs/{run_id}/paths/explain", headers=headers, json={**PATH, "kind": kind, **extra})


# ---------------------------------------------------------------- through the API
def test_explanation_uses_server_evidence_and_is_stored_apart(client, make_user, fake, llm, db_factory):
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    answer = ask(client, headers, run_id).json()
    assert answer["passed"] and answer["attempts"] == 1 and answer["kind"] == "explanation"
    assert answer["evidence"]["outcome"] == "failed" and answer["evidence"]["decision"]["policy_id"] == "7"
    assert [r["code"] for r in answer["intended_access"]] == ["REQ-01"]
    prompt = llm["llm"].calls[0]["messages"][1]["content"]
    assert "OUTCOME CODE (the result of the trace): DENIED_OUT" in prompt     # the exact code stays in the facts
    assert "Batfish" not in prompt                                             # the engine's name never does
    assert "POLICY ACTION (the policy's configured action, not the disposition)" in prompt
    assert "INTENDED ACCESS: REQ-01" in prompt
    session = db_factory()
    [row] = session.scalars(select(PathExplanation)).all()
    assert (row.kind, row.run_id, row.source, row.port) == ("explanation", run_id, "pc-a", 443)
    assert session.scalars(select(ChatMessage)).all() == []  # never in AI Analyst history


def test_remediation_has_its_own_format_and_checks(client, make_user, fake, llm):
    llm["llm"] = FakeLLM(REMEDY_OK)
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    answer = ask(client, headers, run_id, kind="remediation").json()
    assert answer["passed"], answer["problems"]
    assert "CONDITIONALLY on the intended access" in llm["llm"].calls[0]["messages"][1]["content"]


def test_one_retry_with_the_problems_listed(client, make_user, fake, llm, db_factory):
    llm["llm"] = FakeLLM(BAD, EXPLAIN_OK)
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    answer = ask(client, headers, run_id).json()
    assert answer["passed"] and answer["attempts"] == 2
    retry = llm["llm"].calls[1]["messages"][1]["content"]
    assert "rejected by an automatic check" in retry and "10.9.9.9" in retry and "OUTCOME CODE" in retry
    rows = db_factory().scalars(select(PathExplanation).order_by(PathExplanation.id)).all()
    assert [r.check_result["passed"] for r in rows] == [False, True]


def test_remaining_problems_are_returned(client, make_user, fake, llm):
    llm["llm"] = FakeLLM(BAD, BAD)
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    answer = ask(client, headers, run_id).json()
    assert answer["passed"] is False and answer["problems"]


def test_long_evidence_is_never_cut(client, make_user, fake, llm):
    reason = "No matching source locations. " + "detail " * 600  # far beyond the chat's 2000 characters
    headers, _, run_id = analysed(client, make_user, fake)

    def cannot(*args):
        raise BatfishQueryError("reachability", reason)
    fake["bf"].reachability = cannot
    llm["llm"] = FakeLLM("1. Result: The outcome is unknown: The analysis could not test it. 2. Deciding evidence: not provided. "
                         "3. Limits: Batfish gave no trace.")
    answer = ask(client, headers, run_id).json()
    assert answer["evidence"]["outcome"] == "unknown"
    assert reason.strip() in llm["llm"].calls[0]["messages"][1]["content"]


def test_ownership_csrf_completed_run_and_failures(client, make_user, fake, llm):
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish(), email="alice@example.com")
    assert client.post(f"/runs/{run_id}/paths/explain", json={**PATH, "kind": "explanation"}).status_code == 403
    llm["llm"] = FakeLLM(LLMError("The AI service is busy (rate limit). Please try again in a minute."))
    assert ask(client, headers, run_id).status_code == 503
    fake["bf"].fail = True
    response = ask(client, headers, run_id)
    assert response.status_code == 503 and "Run the analysis again" in response.json()["detail"]
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    bob = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    assert ask(client, bob, run_id).status_code == 404


def test_run_must_be_completed(client, make_user, fake, llm):
    headers, _, run_id = analysed(client, make_user, fake, FakeBatfish(cables=0))  # blocked by the parse gate
    assert ask(client, headers, run_id).status_code == 409


def test_kind_is_validated(client, make_user, fake, llm):
    headers, _, run_id = analysed(client, make_user, fake)
    assert ask(client, headers, run_id, kind="poem").status_code == 422


# ---------------------------------------------------------------- the checks themselves
EVIDENCE = {"flow": {"source": {"id": "app-s", "name": "APP-S", "ip": "10.10.30.10"},
                     "destination": {"id": "db-s", "name": "DB-S", "ip": "10.10.40.10"}, "protocol": "TCP", "port": 1433},
            "outcome": "failed", "dispositions": ["DENIED_OUT"], "hops": [{"node": "app-s"}, {"node": "i-fw"}],
            "decision": {"device": "i-fw", "input_interface": "vlan30", "output_interface": "vlan40", "policy_id": "40",
                         "policy_name": "allow-app-db", "action": "DENY", "routes": []}, "reason": None}
LINES = facts(EVIDENCE, [{"code": "REQ-05", "expected": "allow", "status": "fail", "description": "app-s to db-s"}])
GOOD_S2 = ("1. Result: Traffic from APP-S to DB-S on TCP/1433 was denied. 2. Deciding evidence: i-fw applied policy 40 "
           "(allow-app-db), whose action is DENY; Batfish's disposition is DENIED_OUT. 3. Limits: the full rule is not provided.")


def test_real_s2_style_answer_passes():
    assert check_explanation(GOOD_S2, LINES, EVIDENCE) == []


@pytest.mark.parametrize("text,problem", [
    (GOOD_S2.replace("whose action is DENY; Batfish's disposition is DENIED_OUT", "resulting in a DENY disposition"), "ACTION"),
    (GOOD_S2.replace("was denied", "was allowed"), "allow wording"),
    (GOOD_S2.replace("i-fw applied policy 40", "the firewall applied a policy"), "does not name policy 40"),
    (GOOD_S2.replace("policy 40 (allow-app-db)", "policy 41 (allow-app-db)"), "policy 41"),
    (GOOD_S2.replace("TCP/1433", "TCP/22"), "port 22"),
    (GOOD_S2.replace("3. Limits:", "Limits:"), "3-point format"),
])
def test_explanation_problems_are_caught(text, problem):
    assert any(problem in p for p in check_explanation(text, LINES, EVIDENCE)), check_explanation(text, LINES, EVIDENCE)


def test_policy_name_and_requirement_wording_are_not_contradictions():
    text = GOOD_S2.replace("was denied.", "was denied, although REQ-05 says it must be allowed.")
    assert check_explanation(text, LINES, EVIDENCE) == []


def test_accepted_and_unknown_outcomes():
    accepted = {**EVIDENCE, "outcome": "accepted", "dispositions": ["ACCEPTED"], "decision": None}
    lines = facts(accepted, [])
    ok = "1. Result: The traffic was accepted. 2. Deciding evidence: Batfish reports ACCEPTED. 3. Limits: no policy detail."
    assert check_explanation(ok, lines, accepted) == []
    assert any("block wording" in p for p in check_explanation(ok.replace("was accepted", "was blocked"), lines, accepted))
    unknown = {**accepted, "outcome": "unknown", "dispositions": [], "reason": "No matching source locations"}
    assert any("unknown" in p for p in check_explanation(ok, facts(unknown, []), unknown))


REMEDY_S2 = ("1. Review: Confirm that REQ-05 requires APP-S to reach DB-S on TCP/1433. 2. Candidate change: If REQ-05 "
             "requires it, change the action of policy 40 on i-fw to accept. 3. Verification: Re-run the analysis.")


def test_remediation_must_be_conditional_and_not_invent_scope():
    assert check_remediation(REMEDY_S2, LINES, EVIDENCE) == []
    unconditional = REMEDY_S2.replace("If REQ-05 requires it, change", "Change")
    assert any("conditional" in p for p in check_remediation(unconditional, LINES, EVIDENCE))
    invented = REMEDY_S2.replace("to accept", "to accept for 10.10.30.0/24 and add policy 45")
    problems = " | ".join(check_remediation(invented, LINES, EVIDENCE))
    assert "10.10.30.0/24" in problems and "policy 45" in problems
    claims = REMEDY_S2.replace("Re-run the analysis.", "The fix is verified.")
    assert any("verified" in p for p in check_remediation(claims, LINES, EVIDENCE))


# ---------------------------------------------------------------- the real Qwen answers from the S2 browser test
REAL_EXPLANATION = (
    "1. Result: The path from APP-S to DB-S on TCP/1433 failed.\n"
    "2. Deciding evidence: Device i-fw evaluated policy 40 (allow-app-db), which has a configured POLICY ACTION of DENY, "
    "resulting in a BATFISH DISPOSITION of DENIED_OUT.\n"
    "3. Limits: The facts do not provide the policy's full rule details, rule order, or live service state.")
REAL_REMEDIATION = (
    "1. Review: Confirm with stakeholders that REQ-05 intends to allow traffic from APP-S (10.10.30.10) to DB-S "
    "(10.10.40.10) on TCP/1433, as the current trace shows a DENIED_OUT disposition at i-fw.\n"
    "2. Candidate change: If REQ-05 requires this access, investigate why policy 40 (allow-app-db) on i-fw is configured "
    "with a DENY action, or if the flow is being matched by a different, higher-priority deny rule not provided in the facts.\n"
    "3. Verification: After any configuration adjustments, re-run the TwinSight analysis for this specific path to confirm "
    "the disposition changes to ALLOWED and that the intended access is satisfied.")


def test_real_explanation_passes():
    assert check_explanation(REAL_EXPLANATION, LINES, EVIDENCE) == []


def test_real_remediation_is_caught_for_both_slips():
    problems = check_remediation(REAL_REMEDIATION, LINES, EVIDENCE)
    assert any("'ALLOWED' as an outcome code" in p for p in problems), problems
    assert any("another rule may have decided the flow" in p and "policy 40" in p for p in problems), problems
    assert len(problems) == 2, problems  # nothing else in it is wrong


def test_real_remediation_passes_once_both_slips_are_corrected():
    fixed = (REAL_REMEDIATION
             .replace(", or if the flow is being matched by a different, higher-priority deny rule not provided in the facts", "")
             .replace("the disposition changes to ALLOWED", "the disposition changes to ACCEPTED"))
    assert check_remediation(fixed, LINES, EVIDENCE) == []


@pytest.mark.parametrize("sentence", [
    "Traffic should be allowed if REQ-05 requires it.",           # ordinary wording, not a disposition claim
    "Confirm the traffic is allowed after the change.",
    "Batfish reports DENIED_OUT for this flow.",                  # a real disposition
    "The DENIED_OUT disposition shows the flow was stopped.",
    "Re-run the analysis to confirm the disposition is ACCEPTED.",
])
def test_ordinary_wording_and_real_dispositions_are_fine(sentence):
    text = REMEDY_S2.replace("Re-run the analysis.", sentence)
    assert not any("disposition" in p for p in check_remediation(text, LINES, EVIDENCE)), check_remediation(text, LINES, EVIDENCE)


@pytest.mark.parametrize("sentence", [
    "Re-run the analysis until Batfish reports ALLOWED.",
    "The PERMITTED disposition would confirm the fix.",
    "Re-run and check the disposition becomes PASSED.",
])
def test_invented_dispositions_are_caught(sentence):
    text = REMEDY_S2.replace("Re-run the analysis.", sentence)
    assert any("as an outcome code" in p for p in check_remediation(text, LINES, EVIDENCE))


@pytest.mark.parametrize("sentence,flagged", [
    ("Check whether another policy denies this flow first.", True),
    ("An earlier rule may be matching the traffic.", True),
    ("Make sure the change does not open access from other sources.", False),   # not about rules
    ("Confirm other requirements still pass.", False),
    ("Check that no other policies are weakened.", False),                       # rules, but not deciding the flow
])
def test_other_rule_speculation(sentence, flagged):
    text = REMEDY_S2.replace("Re-run the analysis.", "Re-run the analysis. " + sentence)
    found = any("another rule may have decided" in p for p in check_remediation(text, LINES, EVIDENCE))
    assert found is flagged


def test_other_rule_check_only_applies_when_batfish_named_a_policy():
    no_policy = {**EVIDENCE, "decision": {**EVIDENCE["decision"], "policy_id": None, "policy_name": None}}
    text = ("1. Review: Confirm REQ-05. 2. Candidate change: If REQ-05 requires it, check whether a different rule "
            "should permit this flow, since no policy matched. 3. Verification: Re-run the analysis.")
    assert not any("another rule" in p for p in check_remediation(text, facts(no_policy, []), no_policy))


def test_prompt_states_both_facts(client, make_user, fake, llm):
    llm["llm"] = FakeLLM(REMEDY_OK)
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    ask(client, headers, run_id, kind="remediation")
    prompt = llm["llm"].calls[0]["messages"][1]["content"]
    assert "identified by the traffic analysis: no other rule decided this flow" in prompt
    assert "Batfish" not in prompt
    assert "there is no 'ALLOWED' outcome code" in prompt
    assert "propose the specific change to the deciding policy" in prompt


def test_label_words_before_disposition_are_not_values():
    text = REAL_EXPLANATION.replace("BATFISH DISPOSITION of DENIED_OUT", "BATFISH DISPOSITION DENIED_OUT")
    assert check_explanation(text, LINES, EVIDENCE) == []


# ---------------------------------------------------------------- browser test, 27 Oct: first attempts that were retried
ROW9_EXPLANATION = (
    "1. The path from APP-S to DB-S on TCP/1433 failed because the flow was denied at the intermediate firewall.\n"
    "2. The deciding device is i-fw, where policy 40 (allow-app-db) has a configured action of DENY, resulting in a "
    "Batfish disposition of DENIED_OUT.\n"
    "3. The facts do not provide the full rule details, rule order, or live service state, so the specific matching "
    "criteria and operational status are unknown.")
ROW11_REMEDIATION = (
    "1. Review: Confirm that REQ-05 intends to allow traffic from APP-S (10.10.30.10) to DB-S (10.10.40.10) on TCP/1433, "
    "as the current trace shows this flow is denied.\n"
    "2. Candidate change: If REQ-05 requires this access, change the action of deciding policy 40 (allow-app-db) on "
    "device i-fw from DENY to PERMIT. Do not assume other rules or scopes apply, as Batfish identified this specific "
    "policy as the decider.\n"
    "3. Verification: Re-run the Batfish analysis for this specific path to confirm the disposition changes to ACCEPTED, "
    "ensuring the configuration change resolves thefailure without introducing new issues.")


def test_row9_numbered_points_without_labels_are_accepted():
    assert check_explanation(ROW9_EXPLANATION, LINES, EVIDENCE) == []


def test_content_checks_still_apply_to_unlabelled_points():
    wrong = ROW9_EXPLANATION.replace("failed because the flow was denied", "was allowed")
    assert any("allow wording" in p for p in check_explanation(wrong, LINES, EVIDENCE))
    no_policy = ROW9_EXPLANATION.replace("where policy 40 (allow-app-db) has", "where a rule has")
    assert any("does not name policy 40" in p for p in check_explanation(no_policy, LINES, EVIDENCE))


@pytest.mark.parametrize("text", [
    "1. The path failed. 2. i-fw policy 40.",                                  # only two points
    "The path failed at i-fw because policy 40 denies it; limits unknown.",   # not numbered
    "1. Result: failed.\n3. Deciding evidence: policy 40.\n2. Limits: none.",  # wrong order
])
def test_format_is_still_required(text):
    assert check_explanation(text, LINES, EVIDENCE)[0].startswith("The answer is not in the requested 3-point format")


def test_row11_negated_mention_of_other_rules_is_not_speculation():
    assert check_remediation(ROW11_REMEDIATION, LINES, EVIDENCE) == []


@pytest.mark.parametrize("sentence,flagged", [
    ("Do not assume other rules apply.", False),
    ("No other policy decided this flow.", False),
    ("Change policy 40 rather than another rule that might match.", False),
    ("Or the flow may be matched by a different, higher-priority deny rule.", True),   # the original slip
    ("Check whether another policy denies this flow first.", True),
])
def test_negation_aware_other_rule_check(sentence, flagged):
    text = REMEDY_S2.replace("Re-run the analysis.", "Re-run the analysis. " + sentence)
    assert any("another rule may have decided" in p for p in check_remediation(text, LINES, EVIDENCE)) is flagged


# ---------------------------------------------------------------- plain-language wording keeps the checks effective
PLAIN_EXPLANATION = (
    "1. Result: The path from APP-S to DB-S on TCP/1433 failed.\n"
    "2. Deciding evidence: Device i-fw evaluated policy 40 (allow-app-db), which has a configured POLICY ACTION of DENY, "
    "resulting in an outcome code of DENIED_OUT: the traffic was blocked by a firewall policy.\n"
    "3. Limits: The facts do not provide the policy's full rule details, rule order, or live service state.")


def test_a_plain_language_answer_with_the_right_outcome_passes():
    """A supported claim in everyday words plus the real outcome code is accepted, and the engine is never named."""
    assert check_explanation(PLAIN_EXPLANATION, LINES, EVIDENCE) == []
    assert "Batfish" not in PLAIN_EXPLANATION


@pytest.mark.parametrize("text", [
    "The traffic analysis reports BLOCKED for this flow, so the policy must be changed.",       # engine-free wording, invented code
    "The analysis shows DENIED at i-fw.",
    "Device i-fw returned an outcome code of REJECTED.",
    "Re-run until Batfish reports ALLOWED.",                                                     # the old wording is still caught
])
def test_unsupported_outcome_claims_are_still_caught_in_plain_wording(text):
    problems = check_remediation(REMEDY_S2.replace("Re-run the analysis.", text), LINES, EVIDENCE)
    assert any("as an outcome code" in p for p in problems), (text, problems)


def test_a_plain_outcome_sentence_without_a_code_is_not_a_claim():
    """'traffic was blocked by a firewall policy' is everyday wording, not an outcome-code claim: no false warning."""
    text = ("1. Review: Confirm that REQ-05 intends this access; the traffic was blocked by a firewall policy at i-fw.\n"
            "2. Candidate change: If REQ-05 requires this access, change the action of policy 40 on i-fw.\n"
            "3. Verification: Re-run the analysis for this path.")
    assert not any("as an outcome code" in p for p in check_remediation(text, LINES, EVIDENCE))


def test_the_other_rule_check_still_fires_with_engine_free_wording():
    text = ("1. Review: Confirm REQ-05.\n2. Candidate change: The flow may be matched by a different, higher-priority deny "
            "rule not listed in the facts.\n3. Verification: Re-run the analysis.")
    assert any("identified policy 40 as the deciding policy" in p for p in check_remediation(text, LINES, EVIDENCE))
