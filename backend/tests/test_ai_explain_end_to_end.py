"""Issue 4 (2 Dec): the explanation of a finding whose flow passes one firewall and is denied at the next.

Repro shape: Combined run, LAB-HTTP-01 (TCP/8000 must be allowed). FW1 permits and forwards; FW2 policy 2 denies; the
requirement FAILS end to end. Two problems were seen:
1. the model wrote "WHAT HAPPED" with escaped Markdown; the format check rightly rejected it, but the near-miss heading
   and the backslashes reached the screen — tidy() now normalises both, and a genuinely malformed answer still fails;
2. an earlier answer said "FW1 satisfied the end-to-end requirement" and passed: the facts never stated the end-to-end
   result or the deciding device, and the checker had no rule for it. build_facts now adds REQUIREMENT RESULT, the
   hop-by-hop PATH and DECIDING DEVICE, and check_explanation flags satisfied/met claims and a block placed at the wrong hop.
"""
from __future__ import annotations

from sqlalchemy import select

from app.models import AIExplanation
from app.services.ai_explain import Facts, check_explanation, device_aliases, tidy
from tests.fakes import step
from tests.test_ai import FakeLLM, llm  # noqa: F401
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401

FACTS = Facts(
    lines=["FINDING TYPE: policy_deny", "REQUIREMENT LAB-HTTP-01 (access): client to server TCP/8000 (expected: allow)",
           "REQUIREMENT RESULT: LAB-HTTP-01 FAIL in this run (end to end, across every hop; a hop that passes the traffic on does not make the requirement pass)",
           "TESTED FLOW: 10.77.10.10 -> 10.77.20.10 TCP/8000", "OUTCOME CODE: DENIED_OUT",
           "DECIDING POLICY: 2 (LAB_CLIENT_TO_SERVER), action deny", "DECISION POINT: ts-fw2 in wan1 out internal1",
           "PATH, HOP BY HOP: LAB-CLIENT (forwarded) -> TS-FW1 (permitted, forwarded) -> TS-SW1 (forwarded) -> TS-FW2 (denied)",
           "DECIDING DEVICE: TS-FW2. TS-FW1, TS-SW1 only passed the traffic on; that is not the end-to-end result and does not satisfy the requirement."],
    outcome="blocked", codes=["LAB-HTTP-01"], must_mention=["policy 2"], policy_name="LAB_CLIENT_TO_SERVER", finding_type="policy_deny",
    decision_device="TS-FW2", upstream_devices=["LAB-CLIENT", "TS-FW1", "TS-SW1"],
    device_aliases=device_aliases(["LAB-CLIENT", "TS-FW1", "TS-SW1", "TS-FW2"], {"TS-FW1": "ts-fw1", "TS-FW2": "ts-fw2", "TS-SW1": "ts-sw1", "LAB-CLIENT": "lab-client"}),
    requirement_results={"LAB-HTTP-01": "fail"})
NEXT = "\nSUGGESTED NEXT STEP: Review policy 2 on TS-FW2 and propose a narrow accept for LAB-HTTP-01, for human review."


def problems(text: str) -> list[str]:
    return check_explanation(tidy(text), FACTS)


# ---------------------------------------------------------------- 1. headings and escaped Markdown
def test_near_miss_headings_and_escaped_markdown_are_normalised():
    raw = ("\\*\\*WHAT HAPPED:\\*\\* LAB-HTTP-01 traffic 10.77.10.10 -> 10.77.20.10 TCP/8000 is blocked at TS-FW2 by policy 2 (deny); "
           "the requirement fails end to end.\n### Suggested next steps\nReview policy 2 on TS-FW2 for LAB-HTTP-01.")
    text = tidy(raw)
    assert text.startswith("**WHAT HAPPENED:** LAB-HTTP-01") and "\n**SUGGESTED NEXT STEP:** Review policy 2" in text
    assert "\\" not in text and "HAPPED" not in text and "###" not in text
    assert check_explanation(text, FACTS) == []
    for variant in ("What happens:", "__WHAT HAPPENED__", "1) WHAT HAPPENED -", "**NEXT STEP:**"):
        assert "**" + ("WHAT HAPPENED" if "HAPP" in variant.upper() else "SUGGESTED NEXT STEP") + ":**" in tidy(variant + " x")


def test_genuinely_malformed_headings_still_fail_the_format_check():
    for raw in ("Summary: blocked at TS-FW2 by policy 2.\nAction: review policy 2.",
                "WHAT: blocked at TS-FW2.\nSTEP: review.",
                "WHAT HAPPENED: blocked at TS-FW2 by policy 2.",                       # second section missing
                "The next step is to review policy 2; what happened is a block."):     # prose, not headings
        assert check_explanation(tidy(raw), FACTS) == ["The answer is not in the requested two-part format."], raw
    assert tidy("The next step is to review policy 2.") == "The next step is to review policy 2."   # prose is never rewritten


# ---------------------------------------------------------------- 2. end-to-end result versus a local permit
def test_local_permit_then_block_is_accepted():
    assert problems("WHAT HAPPENED: LAB-HTTP-01 fails: FW1 allowed the traffic locally, then FW2 blocked it with policy 2 "
                    "(LAB_CLIENT_TO_SERVER), action deny." + NEXT) == []
    assert problems("WHAT HAPPENED: TS-FW1 permitted and forwarded the LAB-HTTP-01 flow, but TS-FW2 denied it by policy 2, so the "
                    "requirement fails end to end." + NEXT) == []


def test_a_claim_that_the_requirement_is_satisfied_is_flagged():
    [p] = problems("WHAT HAPPENED: FW1 satisfied the end-to-end requirement LAB-HTTP-01 with policy 2." + NEXT)
    assert "says the requirement is satisfied by TS-FW1" in p and "LAB-HTTP-01 FAILED in this run (blocked at TS-FW2)" in p
    assert "TS-FW1 only passed the traffic on" in p
    for phrase in ("LAB-HTTP-01 is met on FW1 by policy 2", "the requirement LAB-HTTP-01 passes at TS-FW1 (policy 2)",
                   "policy 2 means LAB-HTTP-01 is fulfilled"):
        assert any("FAILED in this run" in p for p in problems(f"WHAT HAPPENED: {phrase}." + NEXT)), phrase
    # negated, hypothetical or expectation wording is not a claim
    for phrase in ("LAB-HTTP-01 is not satisfied: TS-FW2 denies the flow by policy 2",
                   "LAB-HTTP-01 should be satisfied end to end, but TS-FW2 denies the flow by policy 2",
                   "to satisfy LAB-HTTP-01, policy 2 on TS-FW2 would have to accept the flow; today it denies it"):
        assert problems(f"WHAT HAPPENED: {phrase}." + NEXT) == [], phrase


def test_a_block_placed_at_the_wrong_device_is_flagged_and_an_unqualified_local_allow_still_is():
    [p] = problems("WHAT HAPPENED: LAB-HTTP-01 fails because TS-FW1 blocked the flow with policy 2." + NEXT)
    assert "places the block at TS-FW1, but the deciding device is TS-FW2" in p
    # "FW1 allowed the traffic" with no block in the same sentence is still the old allow-wording slip
    ps = problems("WHAT HAPPENED: FW1 allowed the LAB-HTTP-01 traffic by policy 2. The requirement therefore holds." + NEXT)
    assert any("allow wording" in p for p in ps)


# ---------------------------------------------------------------- 3. the evidence the model receives
class TwoHopDeny:
    """client -> fw1 (permitted, forwarded) -> fw2 (denied by policy 2): the Combined shape."""
    def __init__(self, base):
        self.base = base

    def __getattr__(self, name):
        return getattr(self.base, name)

    def reachability(self, src, dst, start, protocol, port):
        hops = [{"node": "src", "steps": [step("ORIGINATED"), step("TRANSMITTED", output_interface="Gi0/0")]},
                {"node": "fw1", "steps": [step("RECEIVED", input_interface="port1"), step("PERMITTED", filter="interface~port2~OUTGOING_FILTER", filter_type="EGRESS_FILTER"),
                                          step("FORWARDED", output_interface="port2")]},
                {"node": "i-fw", "steps": [step("RECEIVED", input_interface="vlan30"), step("FORWARDED", output_interface="vlan40"),
                                           step("DENIED", filter="interface~vlan40~OUTGOING_FILTER", filter_type="EGRESS_FILTER")]}]
        return [{"disposition": "DENIED_OUT", "hops": hops, "text": "DENIED_OUT via i-fw"}]

    def test_filters(self, node, filters, start, src, dst, protocol, port):
        return [{"Action": "DENY", "Line_Content": "line:7", "Trace": "Matched policy named block-web: 7", "Filter_Name": filters}]


def test_the_prompt_states_the_end_to_end_result_the_path_and_the_deciding_device(client, make_user, fake, llm, db_factory):
    fake["bf"] = TwoHopDeny(fake["bf"])
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    [finding] = [f for f in client.get(f"/runs/{run_id}/findings").json() if f["type"] == "policy_deny"]
    llm["llm"] = FakeLLM("WHAT HAPPENED: REQ-01 fails end to end: fw1 permitted and forwarded 10.0.10.10 -> 10.0.10.20 TCP/443, then I-FW "
                         "denied it by policy 7 (block-web).\nSUGGESTED NEXT STEP: Review policy 7 on I-FW for REQ-01, for human review.")
    result = client.post(f"/findings/{finding['id']}/explain", headers=headers).json()
    assert result["passed"], result["problems"]
    prompt = llm["llm"].calls[0]["messages"][1]["content"]
    assert "REQUIREMENT RESULT: REQ-01 FAIL in this run (end to end" in prompt
    # the fake's nodes are not assets of the fixture package, so the engine names are kept as they are
    assert "PATH, HOP BY HOP: src (passed) -> fw1 (permitted by interface~port2~OUTGOING_FILTER, forwarded) -> i-fw (denied by interface~vlan40~OUTGOING_FILTER)" in prompt
    assert "DECIDING DEVICE: i-fw. src, fw1 only passed the traffic on; that is not the end-to-end result" in prompt
    assert "DECISION POINT: i-fw" in prompt
    # the slip that was let through before is now caught on the real facts, and the retry says what to state
    llm["llm"] = FakeLLM("WHAT HAPPENED: fw1 satisfied the end-to-end requirement REQ-01 with policy 7 (block-web).\nSUGGESTED NEXT STEP: Nothing.",
                         "WHAT HAPPENED: REQ-01 FAILS: I-FW denies 10.0.10.10 -> 10.0.10.20 TCP/443 by policy 7 (block-web); fw1 only forwarded it.\n"
                         "SUGGESTED NEXT STEP: Review policy 7 on I-FW for REQ-01, for human review.")
    result = client.post(f"/findings/{finding['id']}/explain", headers=headers).json()
    assert result["passed"] and result["attempts"] == 2
    first = db_factory().scalars(select(AIExplanation).where(AIExplanation.attempt == 1).order_by(AIExplanation.id.desc())).first()
    assert any("REQ-01 FAILED in this run (blocked at i-fw)" in p for p in first.check_result["problems"])
    assert "name i-fw as the deciding device" in llm["llm"].calls[1]["messages"][1]["content"]
