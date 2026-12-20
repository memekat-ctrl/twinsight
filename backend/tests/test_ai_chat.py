"""TwinSight AI chat: grounded facts, a conversation stays on its run, finding focus, the upgraded checker,
server-confirmed evidence links, real token usage, and the conversation list."""
import pytest

from app.api.ai import get_llm_factory
from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.main import app
from app.services.ai_chat import SYSTEM, check_chat
from tests.conftest import PASSWORD
from tests.test_ai import FakeLLM
from tests.test_analysis_api import DenyingBatfish, fake, sign_in_and_upload  # noqa: F401


@pytest.fixture
def llm():
    holder = {"llm": FakeLLM("REQ-01 fails: policy 7 on fw1 blocks it.")}
    app.dependency_overrides[get_llm_factory] = lambda: (lambda settings: holder["llm"])
    yield holder


def analysed(client, make_user, fake, email="analyst@example.com"):
    fake["bf"] = DenyingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, email)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    return headers, snapshot, run_id


def ask(client, headers, snapshot, **body):
    return client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "Why is it blocked?", **body})


def test_facts_include_tested_flows_devices_and_simulations(client, make_user, fake, llm):
    headers, snapshot, run_id = analysed(client, make_user, fake)
    ask(client, headers, snapshot)
    facts = llm["llm"].calls[0]["messages"][1]["content"]
    assert f"ANALYSIS RUN: #{run_id}" in facts
    assert "TESTED FLOW 10.0.10.10 -> 10.0.10.20 TCP/443: DENIED_OUT" in facts
    assert "DEVICES (from the package):" in facts and "zone Users" in facts
    assert "SAVED SIMULATIONS" in facts and "deciding policy 7 (block-web)" in facts
    assert "you don't have a tested result for that flow" in SYSTEM
    assert "INTERFACES (from the uploaded configuration and cabling" in facts
    assert "PC-A GigabitEthernet0/0: 10.0.10.10/24; cabled to SW1 GigabitEthernet0/1 (access port)" in facts
    assert "decided at fw1 (traffic entered" in facts                      # the finding's decision point
    assert "not included in the information provided to this chat" in SYSTEM
    assert "never say it is not in the snapshot" in SYSTEM


def test_server_confirms_the_evidence_links(client, make_user, fake, llm):
    llm["llm"] = FakeLLM("REQ-01 fails because of policy 7. REQ-99 is also relevant.")
    headers, snapshot, _ = analysed(client, make_user, fake)
    answer = ask(client, headers, snapshot).json()
    assert answer["references"]["requirements"] == ["REQ-01"]                    # REQ-99 does not exist: no link
    assert [f["requirement_codes"] for f in answer["references"]["findings"]] == [["REQ-01"]]


def test_a_conversation_stays_on_its_run(client, make_user, fake, llm):
    llm["llm"] = FakeLLM("first", "second")
    headers, snapshot, first_run = analysed(client, make_user, fake)
    conv = ask(client, headers, snapshot).json()["conversation_id"]
    newer = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    assert newer != first_run
    follow = ask(client, headers, snapshot, conversation_id=conv).json()
    assert follow["run_id"] == first_run                                          # follow-ups never switch runs
    refused = ask(client, headers, snapshot, conversation_id=conv, run_id=newer)
    assert refused.status_code == 409 and f"uses run #{first_run}" in refused.json()["detail"]


def test_finding_focus_adds_its_evidence_and_must_belong_to_the_run(client, make_user, fake, llm):
    headers, snapshot, run_id = analysed(client, make_user, fake)
    finding_id = client.get(f"/runs/{run_id}/findings").json()[0]["id"]
    ask(client, headers, snapshot, finding_id=finding_id)
    assert "FOCUS: the user is discussing this finding:" in llm["llm"].calls[0]["messages"][1]["content"]
    assert ask(client, headers, snapshot, finding_id=999).status_code == 409


def test_real_token_usage_is_returned_when_the_model_reports_it(client, make_user, fake, llm):
    llm["llm"].last_usage = {"prompt_tokens": 2400, "completion_tokens": 180, "total_tokens": 2580}
    headers, snapshot, _ = analysed(client, make_user, fake)
    assert ask(client, headers, snapshot).json()["usage"]["prompt_tokens"] == 2400


def test_conversation_list_is_newest_first_and_private(client, make_user, fake, llm):
    llm["llm"] = FakeLLM("a", "b", "c")
    headers, snapshot, run_id = analysed(client, make_user, fake, "alice@example.com")
    one = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "First question"}).json()["conversation_id"]
    two = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "Second question"}).json()["conversation_id"]
    client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": "follow-up", "conversation_id": one})
    listed = client.get(f"/snapshots/{snapshot['id']}/chats").json()
    assert [c["conversation_id"] for c in listed] == [one, two]
    assert (listed[0]["title"], listed[0]["messages"], listed[0]["run_id"]) == ("First question", 4, run_id)
    history = client.get(f"/snapshots/{snapshot['id']}/chat/{one}").json()
    assert history[1]["references"] is not None and history[1]["run_id"] == run_id
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    assert client.get(f"/snapshots/{snapshot['id']}/chats").status_code == 404


FACTS = "TESTED FLOW 10.10.30.10 -> 10.10.40.10 TCP/1433: DENIED_OUT\\ndeciding policy 40 (allow-app-db), policy action DENY"


@pytest.mark.parametrize("answer,problem", [
    ("Policy 41 blocks it.", "policy 41"),
    ("It is blocked on TCP/22.", "port 22"),
    ("The disposition changes to ALLOWED after the fix.", "'ALLOWED'"),
    ("Batfish shows a DENY disposition.", "ACTION"),
    ("The fix has been applied.", "applied"),
    ("Traffic from 10.9.9.9 is blocked.", "10.9.9.9"),
    ("The fix is verified.", "verified"),
])
def test_chat_checker_catches_invented_or_wrong_details(answer, problem):
    assert any(problem in p for p in check_chat(answer, FACTS)), check_chat(answer, FACTS)


def test_chat_checker_allows_grounded_answers():
    answer = ("APP-S cannot reach DB-S on TCP/1433: policy 40 (allow-app-db) has action DENY, so Batfish's disposition "
              "is DENIED_OUT. In Simulation Lab the fix is verified in simulation.")
    assert check_chat(answer, FACTS) == []


# ---------------------------------------------------------------- the question is not evidence (review, 27 Oct)
QUESTION = "Is policy 999 blocking TCP/22?"


@pytest.mark.parametrize("answer", [
    "Yes, policy 999 blocks TCP/22 from APP-S.",
    "Policy 999 is the cause; TCP/22 is denied there.",
])
def test_details_only_from_the_question_cannot_be_asserted(answer):
    problems = " | ".join(check_chat(answer, FACTS, QUESTION))
    assert "policy 999, which comes from the question" in problems
    assert "port 22, which comes from the question" in problems


def test_the_answer_may_say_a_question_detail_is_unsupported():
    answer = ("I don't have any result for policy 999 or TCP/22. The tested flow is APP-S to DB-S on TCP/1433, "
              "blocked because policy 40 has action DENY (disposition DENIED_OUT).")
    assert check_chat(answer, FACTS, QUESTION) == []


def test_earlier_assistant_replies_are_not_evidence(client, make_user, fake, llm):
    # 1st reply invents policy 77; the 2nd repeats it. Neither may pass just because it was said before.
    llm["llm"] = FakeLLM("Policy 77 blocks it.", "As I said, policy 77 blocks it.")
    headers, snapshot, _ = analysed(client, make_user, fake)
    first = ask(client, headers, snapshot).json()
    second = ask(client, headers, snapshot, conversation_id=first["conversation_id"]).json()
    assert any("policy 77" in p for p in first["problems"]) and any("policy 77" in p for p in second["problems"])


def test_a_users_question_details_are_judged_through_the_api(client, make_user, fake, llm):
    llm["llm"] = FakeLLM("Yes, policy 999 blocks it.")
    headers, snapshot, _ = analysed(client, make_user, fake)
    problems = client.post(f"/snapshots/{snapshot['id']}/chat", headers=headers, json={"message": QUESTION}).json()["problems"]
    assert any("policy 999, which comes from the question" in p for p in problems)


# ---------------------------------------------------------------- acceptance fixes: cut-off answers, issue kinds
class CutOffLLM(FakeLLM):
    """A provider that stopped at the output limit: the text ends mid-sentence and finish_reason is 'length'."""
    last_finish_reason = "length"


def test_a_cut_off_answer_is_marked_not_shown_as_finished(client, make_user, fake, llm):
    headers, snapshot, run_id = analysed(client, make_user, fake)
    llm["llm"] = CutOffLLM("The primary active concern is the **recorded down state of")
    response = ask(client, headers, snapshot, message="Summarise the problems.")
    assert response.status_code == 200
    body = response.json()
    assert body["cut_off"] is True
    assert body["reply"] == "The primary active concern is the **recorded down state of"      # kept as received, marked incomplete
    stored = client.get(f"/snapshots/{snapshot['id']}/chat/{body['conversation_id']}").json()
    assert stored[-1]["cut_off"] is True
    # a complete answer is not marked
    llm["llm"] = FakeLLM("REQ-01 fails: policy 7 on fw1 blocks it.")
    assert ask(client, headers, snapshot, conversation_id=body["conversation_id"]).json()["cut_off"] is False


def test_the_system_prompt_asks_for_a_short_complete_well_formed_answer_with_each_issue_once():
    assert "at most about 300 words" in SYSTEM and "finish every sentence" in SYSTEM
    assert "List each issue ONCE" in SYSTEM and "never a current configuration fault" in SYSTEM
    assert "does not mean its requirements pass" in SYSTEM


@pytest.mark.parametrize("issue,expected", [
    ({"type": "interface_recorded_down", "status": "open"}, "RECORDED OBSERVATION"),
    ({"type": "service_stopped", "status": "projected"}, "projected restart is assumed on top of it"),
    ({"type": "policy_order_concern", "status": "open"}, "CONFIGURATION CONCERN"),
    ({"type": "missing_vlan", "status": "open", "sources": ["static VLAN-path check"]}, "CONFIGURATION GAP"),
    ({"type": "missing_vlan", "status": "open", "sources": ["traffic diagnosis", "static VLAN-path check"]}, "TRAFFIC FAULT"),
    ({"type": "port_shutdown", "status": "open"}, "TRAFFIC FAULT"),
])
def test_issue_status_lines_say_what_kind_of_thing_each_issue_is(issue, expected):
    from app.services.ai_chat import issue_kind
    assert expected in issue_kind(issue)
