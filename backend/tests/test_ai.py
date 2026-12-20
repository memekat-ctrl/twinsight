"""AI explanations and chat, with a scripted stand-in for the model (no network, no key)."""
import logging
from types import SimpleNamespace

import httpx
import groq
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.api.ai import get_llm_factory
from app.core.config import Settings
from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.main import app
from app.models import AIExplanation, ChatMessage
from app.services.ai_explain import Facts, check_explanation, tidy
from app.services.llm_client import NOT_CONFIGURED, GroqClient, LLMError, strip_reasoning
from tests.conftest import PASSWORD
from tests.test_analysis_api import DenyingBatfish, fake, sign_in_and_upload  # noqa: F401

GOOD = ("WHAT HAPPENED: REQ-01 traffic from 10.0.10.10 to 10.0.10.20 TCP/443 is blocked at fw1 by policy 7 (block-web).\n"
        "SUGGESTED NEXT STEP: Review policy 7 and propose a narrow rule for REQ-01, for human review.")
BAD = ("WHAT HAPPENED: The traffic is allowed and the source 10.9.9.9 is trusted.\n"
       "SUGGESTED NEXT STEP: Nothing to do; the fix has been applied.")


class FakeLLM:
    model = "fake-model"

    def __init__(self, *replies):
        self.replies, self.calls = list(replies), []

    def complete(self, messages, max_tokens, temperature, json_mode=False):
        self.calls.append({"messages": messages, "max_tokens": max_tokens, "temperature": temperature})
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


@pytest.fixture
def llm():
    holder = {"llm": FakeLLM(GOOD)}
    app.dependency_overrides[get_llm_factory] = lambda: (lambda settings: holder["llm"])
    yield holder


def analysed_finding(client, make_user, fake, email="analyst@example.com"):
    fake["bf"] = DenyingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, email)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    finding_id = client.get(f"/runs/{run_id}/findings").json()[0]["id"]
    return headers, snapshot, run_id, finding_id


# ---------------- the checker ----------------
FACTS = Facts(lines=["TESTED FLOW: 10.0.10.10 -> 10.0.10.20 TCP/443", "DECIDING POLICY: 7 (block-web)"],
              outcome="blocked", codes=["REQ-01"], must_mention=["policy 7"], policy_name="block-web")


def test_good_answer_passes():
    assert check_explanation(tidy(GOOD), FACTS) == []


def test_bad_answer_problems_are_all_named():
    problems = " | ".join(check_explanation(tidy(BAD), FACTS))
    for expected in ("'trusted'", "allow wording", "policy 7", "10.9.9.9", "requirement (REQ-01)", "applied"):
        assert expected in problems


def test_policy_name_containing_allow_is_not_a_contradiction():
    facts = Facts(lines=FACTS.lines, outcome="blocked", codes=["REQ-01"], must_mention=["policy 7"],
                  policy_name="allow-app-db")
    answer = tidy("WHAT HAPPENED: REQ-01 is blocked by policy 7 (allow-app-db), whose action is deny.\n"
                  "SUGGESTED NEXT STEP: Review policy 7.")
    assert check_explanation(answer, facts) == []


def test_negated_permit_is_fine():
    answer = tidy("WHAT HAPPENED: REQ-01 is blocked because no policy permits it; policy 7 denies it.\n"
                  "SUGGESTED NEXT STEP: Review policy 7.")
    assert check_explanation(answer, FACTS) == []


REAL_QWEN = ("**WHAT HAPPENED:** Requirement REQ-05 mandates that traffic from app-s (10.10.30.10) to db-s (10.10.40.10) "
             "over TCP/1433 be allowed, but Batfish analysis shows this flow is denied at device I-FW. The denial is caused "
             "by policy 40 (allow-app-db), which has a DENY action for traffic entering vlan30 and exiting vlan40.\n"
             "**SUGGESTED NEXT STEP:** Review the configuration of policy 40 on I-FW to determine if the action should be "
             "changed from DENY to PERMIT to satisfy the access requirement.")
REAL_FACTS = Facts(lines=["TESTED FLOW: 10.10.30.10 -> 10.10.40.10 TCP/1433", "DECIDING POLICY: 40 (allow-app-db)"],
                   outcome="blocked", codes=["REQ-05"], must_mention=["policy 40"], policy_name="allow-app-db")


def test_real_qwen_answer_describing_the_requirement_passes():
    """Regression: Qwen's real S2 answer was wrongly flagged for 'be allowed'."""
    assert check_explanation(tidy(REAL_QWEN), REAL_FACTS) == []


@pytest.mark.parametrize("phrase", ["the traffic is allowed", "policy 40 permits this flow", "it was allowed through"])
def test_real_contradictions_are_still_caught(phrase):
    answer = tidy(f"WHAT HAPPENED: REQ-05: {phrase} by policy 40.\nSUGGESTED NEXT STEP: Review policy 40.")
    assert any("allow wording" in p for p in check_explanation(answer, REAL_FACTS))


def test_wrong_format_is_caught():
    assert check_explanation("It is blocked by policy 7.", FACTS) == ["The answer is not in the requested two-part format."]


def test_reasoning_blocks_are_removed():
    assert strip_reasoning("<think>let me think</think>\nAnswer") == "Answer"
    assert strip_reasoning("<think>ran out of tokens") == ""


# ---------------- explanations through the API ----------------
def test_explanation_passes_first_time_and_is_stored(client, make_user, fake, llm, db_factory):
    headers, _, _, finding_id = analysed_finding(client, make_user, fake)
    result = client.post(f"/findings/{finding_id}/explain", headers=headers).json()
    assert result["passed"] and result["attempts"] == 1 and "policy 7" in result["text"]
    call = llm["llm"].calls[0]
    assert call["max_tokens"] == 700 and call["temperature"] == 0.0
    prompt = call["messages"][1]["content"]
    assert "REQUIREMENT REQ-01" in prompt and "DECIDING POLICY: 7 (block-web)" in prompt
    assert "hostname" not in prompt  # no raw configs are sent
    [row] = db_factory().scalars(select(AIExplanation)).all()
    assert row.check_result == {"passed": True, "problems": []}


def test_failed_answer_is_retried_with_the_problems(client, make_user, fake, llm, db_factory):
    llm["llm"] = FakeLLM(BAD, GOOD)
    headers, _, _, finding_id = analysed_finding(client, make_user, fake)
    result = client.post(f"/findings/{finding_id}/explain", headers=headers).json()
    assert result["passed"] and result["attempts"] == 2
    retry_prompt = llm["llm"].calls[1]["messages"][1]["content"]
    assert "rejected by an automatic check" in retry_prompt and "10.9.9.9" in retry_prompt
    rows = db_factory().scalars(select(AIExplanation).order_by(AIExplanation.id)).all()
    assert [r.check_result["passed"] for r in rows] == [False, True]
    history = client.get(f"/findings/{finding_id}/explanations").json()
    assert [h["attempt"] for h in history] == [2, 1]


def test_remaining_problems_are_shown_not_hidden(client, make_user, fake, llm):
    llm["llm"] = FakeLLM(BAD, BAD)
    headers, _, _, finding_id = analysed_finding(client, make_user, fake)
    result = client.post(f"/findings/{finding_id}/explain", headers=headers).json()
    assert result["passed"] is False and result["problems"] and result["attempts"] == 2


def test_model_unavailable_is_a_clear_503(client, make_user, fake, llm):
    llm["llm"] = FakeLLM(LLMError("The AI service is busy (rate limit). Please try again in a minute."))
    headers, _, _, finding_id = analysed_finding(client, make_user, fake)
    response = client.post(f"/findings/{finding_id}/explain", headers=headers)
    assert response.status_code == 503 and "busy" in response.json()["detail"]


def test_explain_needs_csrf_and_ownership(client, make_user, fake, llm):
    _, _, _, finding_id = analysed_finding(client, make_user, fake, "alice@example.com")
    assert client.post(f"/findings/{finding_id}/explain").status_code == 403
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    bob = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    assert client.post(f"/findings/{finding_id}/explain", headers=bob).status_code == 404
    assert client.get(f"/findings/{finding_id}/explanations").status_code == 404


# ---------------- chat ----------------
def test_chat_answers_from_the_run_and_keeps_the_conversation(client, make_user, fake, llm, db_factory):
    llm["llm"] = FakeLLM("REQ-01 fails because policy 7 blocks it.", "Policy 7 is on fw1.")
    headers, snapshot, run_id, _ = analysed_finding(client, make_user, fake)
    first = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "Why does REQ-01 fail?"}).json()
    assert first["run_id"] == run_id and first["problems"] == []
    facts = llm["llm"].calls[0]["messages"][1]["content"]
    assert "REQ-01 [access]" in facts and "[policy_deny]" in facts
    assert llm["llm"].calls[0]["temperature"] == 0.2
    second = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers,
                         json={"message": "Where is it?", "conversation_id": first["conversation_id"]}).json()
    assert second["conversation_id"] == first["conversation_id"]
    sent = [m["content"] for m in llm["llm"].calls[1]["messages"]]
    assert "Why does REQ-01 fail?" in sent and "REQ-01 fails because policy 7 blocks it." in sent  # history included
    history = client.get(f"/snapshots/{snapshot['id']}/chat/{first['conversation_id']}").json()
    assert [m["sender"] for m in history] == ["user", "assistant", "user", "assistant"]


def test_chat_flags_invented_addresses(client, make_user, fake, llm):
    llm["llm"] = FakeLLM("The problem is 192.168.99.1, which is malicious.")
    headers, snapshot, _, _ = analysed_finding(client, make_user, fake)
    result = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "What is wrong?"}).json()
    assert any("192.168.99.1" in p for p in result["problems"]) and any("malicious" in p for p in result["problems"])


def test_chat_needs_a_completed_run(client, make_user, fake, llm):
    headers, snapshot = sign_in_and_upload(client, make_user)
    response = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "hi"})
    assert response.status_code == 409


def test_chat_conversations_are_private(client, make_user, fake, llm):
    llm["llm"] = FakeLLM("Answer.")
    headers, snapshot, _, _ = analysed_finding(client, make_user, fake, "alice@example.com")
    conv = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "hi"}).json()["conversation_id"]
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    bob = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    assert client.post(f"/snapshots/{snapshot['id']}/chat", headers=bob,
                       json={"message": "hi", "conversation_id": conv}).status_code == 404
    assert client.get(f"/snapshots/{snapshot['id']}/chat/{conv}").status_code == 404


def test_chat_message_length_is_limited(client, make_user, fake, llm):
    headers, snapshot, _, _ = analysed_finding(client, make_user, fake)
    response = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "x" * 2001})
    assert response.status_code == 422


# ---------------- the Groq client itself ----------------
def groq_error(cls, status, headers=None):
    response = httpx.Response(status, headers=headers or {}, request=httpx.Request("POST", "https://api.groq.com"))
    return cls("error", response=response, body=None)


def make_client(responses, sleeps):
    settings = Settings(groq_api_key=SecretStr("gsk_testkey"), llm_rate_limit_max_wait_seconds=30)
    client = GroqClient(settings, sleep=sleeps.append)
    calls = []

    def create(**kwargs):
        calls.append(kwargs)
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=item))])
    client._client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    return client, calls


def test_every_call_sets_model_seed_temperature_and_token_limit():
    client, calls = make_client(["<think>x</think>ok"], [])
    assert client.complete([{"role": "user", "content": "q"}], 700, 0.0) == "ok"
    assert calls[0]["model"] == "qwen/qwen3.8-27b" and calls[0]["seed"] == 7
    assert calls[0]["max_completion_tokens"] == 700 and calls[0]["temperature"] == 0.0


def test_rate_limit_is_waited_out_once():
    sleeps = []
    client, _ = make_client([groq_error(groq.RateLimitError, 429, {"retry-after": "12"}), "ok"], sleeps)
    assert client.complete([], 700, 0.0) == "ok" and sleeps == [12.0]


def test_rate_limit_longer_than_allowed_is_a_clear_error():
    client, _ = make_client([groq_error(groq.RateLimitError, 429, {"retry-after": "600"})], [])
    with pytest.raises(LLMError, match="busy"):
        client.complete([], 700, 0.0)


def test_rejected_key_is_reported_without_the_key(caplog):
    caplog.set_level(logging.WARNING, logger="app.services.llm_client")
    client, _ = make_client([groq_error(groq.AuthenticationError, 401)], [])
    with pytest.raises(LLMError) as exc:
        client.complete([], 700, 0.0)
    assert str(exc.value) == NOT_CONFIGURED and "gsk_" not in str(exc.value)
    # the diagnostic detail goes to the server log, still without the key
    logged = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert any("rejected the API key" in m for m in logged)
    assert all("gsk_" not in r.getMessage() for r in caplog.records)


def test_json_mode_falls_back_when_unsupported():
    client, calls = make_client([groq_error(groq.BadRequestError, 400), '{"a": 1}'], [])
    assert client.complete([], 900, 0.0, json_mode=True) == '{"a": 1}'
    assert "response_format" in calls[0] and "response_format" not in calls[1]


def test_missing_key_is_a_clear_error(caplog):
    caplog.set_level(logging.WARNING, logger="app.services.llm_client")
    with pytest.raises(LLMError) as exc:
        GroqClient(Settings(groq_api_key=None))
    assert str(exc.value) == NOT_CONFIGURED and "TWINSIGHT_GROQ_API_KEY" not in str(exc.value)
    # the setting's name is for administrators: it goes to the server log
    assert any(r.levelno == logging.WARNING and "TWINSIGHT_GROQ_API_KEY is not set" in r.getMessage()
               for r in caplog.records)
