"""An oversized chat request (Groq's on-demand plan caps each request at a few thousand tokens and answers 413):
the provider's reason is kept safely, the facts are compacted ONCE and explicitly without dropping any finding,
requirement result, issue status, projection or applied repair, and a request that is still too large fails with
a clear 503 that says what to do."""
import logging
import re

import pytest
from sqlalchemy import select

from app.api.ai import get_llm_factory
from app.main import app
from app.models import AnalysisRun, Finding, FindingRequirement, Requirement, Snapshot
from app.services.ai_chat import SYSTEM, approx_tokens, facts_block
from app.services.llm_client import LLMError, _safe_message, too_large_error
from tests.test_ai import FakeLLM
from tests.test_ai_chat import ask
from tests.package_factory import package_files
from tests.test_analysis_api import DenyingBatfish, fake, sign_in_and_upload  # noqa: F401

GROQ_413 = ("Request too large for model `qwen/qwen3-32b` in organization `org_01kccx1be8fffaz5sbe17` service tier "
            "`on_demand` on tokens per minute (TPM): Limit 6000, Requested 9512, please reduce your message size and "
            "try again. Need more tokens? Upgrade to Dev Tier today at https://console.groq.com/settings/billing")


class FakeStatusError(Exception):
    """Shaped like groq.APIStatusError: a status code, a message and the JSON body."""

    def __init__(self, status_code, message, body=None):
        super().__init__(message)
        self.status_code, self.message, self.body = status_code, message, body


def test_the_providers_413_reason_is_kept_without_the_organization_or_a_key(caplog):
    caplog.set_level(logging.WARNING, logger="app.services.llm_client")
    exc = FakeStatusError(413, GROQ_413, {"error": {"message": GROQ_413, "type": "tokens", "code": "rate_limit_exceeded"}})
    err = too_large_error(exc)
    assert err.too_large and err.limit == 6000 and err.requested == 9512
    text = str(err)
    assert "allows 6000 tokens per request" in text and "needed 9512" in text and "(413)" in text
    assert "org_" not in text and "gsk_" not in text
    safe = _safe_message(exc)
    assert "org_" not in safe
    assert "gsk_" not in safe
    assert "[organization hidden]" in safe
    assert _safe_message(FakeStatusError(413, "rejected key gsk_abc123DEF")) == "rejected key [key hidden]"
    # a 413 without numbers: the provider's words go to the server log, not to the user
    other = too_large_error(FakeStatusError(413, "Maximum context length is 131072 tokens. However, your messages resulted in 140000 tokens."))
    assert other.too_large and other.limit is None
    assert "131072" not in str(other) and "(413)" in str(other)
    assert any(r.levelno == logging.WARNING and "131072" in r.getMessage() for r in caplog.records)


class SizeLimitedLLM(FakeLLM):
    """Answers only when the request is at most `max_chars` of content; otherwise refuses it like Groq's 413."""

    def __init__(self, max_chars, *replies):
        super().__init__(*replies)
        self.max_chars = max_chars

    def complete(self, messages, max_tokens, temperature, json_mode=False):
        self.calls.append({"messages": messages, "max_tokens": max_tokens, "temperature": temperature})
        size = sum(len(m["content"]) for m in messages)
        if size > self.max_chars:
            raise LLMError(f"The AI service refused the request as too large (413): the service allows 6000 tokens per request "
                           f"on this plan and this request needed {approx_tokens(' ' * size) + max_tokens}.",
                           too_large=True, limit=6000, requested=approx_tokens(" " * size) + max_tokens)
        return self.replies.pop(0)


@pytest.fixture
def sized(settings):
    holder = {}

    def install(max_chars, *replies):
        holder["llm"] = SizeLimitedLLM(max_chars, *replies)
        app.dependency_overrides[get_llm_factory] = lambda: (lambda s: holder["llm"])
        return holder["llm"]
    yield install


def analysed(client, make_user, fake, email="analyst@example.com"):
    """A run with enough tested flows for the full facts to be clearly larger than the compact ones (many
    requirements, several ports each), as a combined package is."""
    files = package_files()
    reqs = files["package/requirements.json"]
    for n in range(2, 14):
        reqs["access"].append({"id": f"REQ-{n:02d}", "sources": ["users"], "destinations": ["srv-1"], "ip_protocols": ["TCP"],
                               "destination_ports": [80, 443, 8080, 8443, 9443], "expected": "allow", "enforced_by": []})
    fake["bf"] = DenyingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, email, files=files)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    return headers, snapshot, run_id


def _sizes(db_factory, settings, snapshot_id, run_id):
    with db_factory() as db:
        snap, run = db.get(Snapshot, snapshot_id), db.get(AnalysisRun, run_id)
        return facts_block(db, settings, snap, run), facts_block(db, settings, snap, run, compact=True)


def test_an_oversized_request_is_reduced_once_and_every_omission_is_named(client, make_user, fake, db_factory, settings, sized):
    headers, snapshot, run_id = analysed(client, make_user, fake)
    full, compact = _sizes(db_factory, settings, snapshot["id"], run_id)
    assert len(compact) < len(full)
    llm = sized(len(SYSTEM) + (len(full) + len(compact)) // 2 + 400, "REQ-01 fails: policy 7 on fw1 blocks it.")   # full refused, reduced fits
    response = ask(client, headers, snapshot, message="Summarise the problems in the active twin.")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["reply"].startswith("REQ-01 fails") and len(llm.calls) == 2         # one refusal, one reduced retry
    # every omission is listed for the user, and the facts carry the same list for the model
    assert any("interface list" in o for o in body["omitted"])
    assert any("tested flows beyond the first" in o for o in body["omitted"])
    sent = llm.calls[1]["messages"][1]["content"]
    assert "NOTE: to fit the AI service's request size limit these facts leave out:" in sent
    for o in body["omitted"]:
        assert o in sent
    assert "GigabitEthernet0/0: 10.0.10.10/24" not in sent                       # the interface list is what was trimmed
    with db_factory() as db:
        findings = db.scalars(select(Finding).where(Finding.run_id == run_id)).all()
        codes = db.scalars(select(Requirement.code).where(Requirement.snapshot_id == snapshot["id"])).all()
    assert findings and all(f.summary in sent for f in findings)                 # without a focus: every finding, in full
    assert all(re.search(rf"^- {re.escape(code)} \[", sent, re.M) for code in codes)   # and every requirement result
    assert "ISSUE STATUS" in sent and "deciding policy 7 (block-web)" in sent
    assert sent.count("TESTED FLOW") <= len(codes)                                # at most one tested flow per requirement
    # the stored conversation keeps the omissions, so they stay visible when the chat is reopened
    stored = client.get(f"/snapshots/{snapshot['id']}/chat/{body['conversation_id']}").json()
    assert stored[-1]["omitted"] == body["omitted"]


def test_with_a_finding_in_focus_the_retry_really_narrows_to_that_finding(client, make_user, fake, db_factory, settings, sized):
    headers, snapshot, run_id = analysed(client, make_user, fake)
    with db_factory() as db:
        findings = db.scalars(select(Finding).where(Finding.run_id == run_id).order_by(Finding.id)).all()
        focus = findings[0]
        focus_codes = set(db.scalars(select(Requirement.code).join(FindingRequirement, FindingRequirement.requirement_id == Requirement.id)
                                     .where(FindingRequirement.finding_id == focus.id)).all())
        others = [f for f in findings if f.id != focus.id]
        focus_id, focus_summary, other_summaries = focus.id, focus.summary, [f.summary for f in others]
        all_codes = db.scalars(select(Requirement.code).where(Requirement.snapshot_id == snapshot["id"])).all()
    # a candidate on the focus finding and one on another finding: only the first belongs in the narrowed facts
    mine = client.post(f"/findings/{focus_id}/candidates", headers=headers,
                       json={"change": {"type": "firewall_policy", "device": "fw1", "operation": "set_action", "policy_id": "7", "action": "accept"}}).json()["id"]
    theirs = client.post(f"/findings/{others[0].id}/candidates", headers=headers,
                         json={"change": {"type": "firewall_policy", "device": "fw1", "operation": "set_action", "policy_id": "7", "action": "accept"}}).json()["id"]
    full, _ = _sizes(db_factory, settings, snapshot["id"], run_id)
    llm = sized(len(SYSTEM) + len(full) // 2, "REQ-01 fails: policy 7 on fw1 blocks it.")       # the whole run is refused
    response = ask(client, headers, snapshot, message="Why does this fail?", finding_id=focus_id)
    assert response.status_code == 200, response.text
    body = response.json()
    assert len(llm.calls) == 2
    sent = llm.calls[1]["messages"][1]["content"]
    assert f"REQUIREMENT RESULTS (ONLY the requirements of finding #{focus_id}" in sent
    assert all(re.search(rf"^- {re.escape(code)} \[", sent, re.M) for code in focus_codes)         # its requirements: present
    assert not any(re.search(rf"^- {re.escape(code)} \[", sent, re.M) for code in set(all_codes) - focus_codes)   # the others: not
    assert focus_summary in sent
    assert any(f"candidate #{mine} " in sent for _ in [0]) and f"candidate #{theirs} " not in sent   # its own simulations only
    assert "change {" in sent                                                     # simulations keep their change details
    assert any("other requirements of this run" in o for o in body["omitted"])
    assert any("other findings of this run" in o for o in body["omitted"]) == bool([s for s in other_summaries if s not in sent])
    assert any("interface list" in o for o in body["omitted"])


def test_a_request_too_large_even_when_reduced_fails_clearly_and_points_to_a_finding(client, make_user, fake, sized):
    headers, snapshot, run_id = analysed(client, make_user, fake)
    llm = sized(10)                                                               # nothing fits
    response = ask(client, headers, snapshot, message="Summarise the problems in the active twin.")
    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "too much evidence for one AI request" in detail and "allows 6000 tokens per request" in detail
    assert "left out: the interface list" in detail
    assert "Open a finding and ask TwinSight AI from there" in detail              # advice that really narrows the request
    assert "org_" not in detail and "gsk_" not in detail
    assert len(llm.calls) == 2                                                   # full, then reduced: never a third


def test_other_errors_are_not_retried(client, make_user, fake, llm_busy):
    headers, snapshot, run_id = analysed(client, make_user, fake)
    response = ask(client, headers, snapshot)
    assert response.status_code == 503 and "busy" in response.json()["detail"]
    assert len(llm_busy.calls) == 1


@pytest.fixture
def llm_busy():
    holder = {"llm": FakeLLM(LLMError("The AI service is busy (rate limit). Please try again in a minute."))}
    app.dependency_overrides[get_llm_factory] = lambda: (lambda s: holder["llm"])
    yield holder["llm"]


def test_a_configured_request_limit_compacts_before_sending(client, make_user, fake, settings, sized):
    settings.llm_request_token_limit = 300                                        # far below this run's full facts
    headers, snapshot, run_id = analysed(client, make_user, fake)
    llm = sized(10**9, "REQ-01 fails: policy 7 on fw1 blocks it.")
    response = ask(client, headers, snapshot)
    assert response.status_code == 200 and response.json()["omitted"]
    assert len(llm.calls) == 1 and "these facts leave out" in llm.calls[0]["messages"][1]["content"]   # the full request was never sent
