"""Network AI: the deciding policy of a tested flow comes from ONE structured source per run and flow.

Observed on the combined package: a forbidden SSH flow ACCEPTED by a broad policy got no deciding policy from the path
test (it was only looked up for denials), so the AI facts had none while the exact-flow finding named it, and the checker
warned "It mentions policy N, which is not in the evidence" when the AI named it correctly. A passing required flow
whose related findings mention that policy must not get it as its deciding policy unless the analysis verified it for
that exact flow. Every case also runs with renamed devices, addresses and policy ids."""
import pytest

from app.services.ai_path import check_explanation, check_policy_claims, facts, policy_refs
from app.services.flow_evidence import CAUSE, policy_refs_of
from app.services.path_test import run_path_test
from tests.fakes import ScriptedBatfish, firewall_trace

NAMES = [
    dict(fw="i-fw", src="hr-pc", src_ip="10.10.10.21", dst="app-s", dst_ip="10.10.30.10", pid="5", other="40", other_fw="p-fw", port=22),
    dict(fw="core-fw-2", src="ops-wks-3", src_ip="172.20.4.33", dst="ledger-01", dst_ip="172.31.9.15", pid="913", other="77", other_fw="edge-gw-9", port=2222),
]


@pytest.fixture(params=NAMES, ids=["demo-like", "renamed"])
def n(request):
    return request.param


def assets(n):
    return [{"id": n["src"], "display_name": n["src"].upper(), "ip": n["src_ip"], "batfish_node": n["src"]},
            {"id": n["dst"], "display_name": n["dst"].upper(), "ip": n["dst_ip"], "batfish_node": n["dst"]}]


def flow(n):
    return {"src": n["src_ip"], "dst": n["dst_ip"], "protocol": "TCP", "port": n["port"], "start": n["src"]}


# ---------------------------------------------------------------- 1. the path test itself
def test_an_accepted_flow_gets_its_permitting_policy_verified_for_that_exact_flow(n):
    gw = ScriptedBatfish(lambda *a: [firewall_trace("ACCEPTED", node=n["fw"], action="PERMITTED")],
                         {(n["fw"], n["src_ip"], n["dst_ip"]): ("PERMIT", n["pid"], "allow-all")})
    result = run_path_test(gw, assets(n), n["src"], n["dst"], "TCP", n["port"])
    assert result["outcome"] == "accepted"
    d = result["decision"]
    assert d["policy_id"] == n["pid"] and d["device"] == n["fw"] and d["effect"] == "permitted"
    assert d["verified_for"] == flow(n)
    assert gw.filter_calls and gw.filter_calls[0][0] == n["fw"]          # looked up at the trace's own filter step


def test_an_accepted_flow_without_a_policy_step_stays_explicitly_unknown(n):
    gw = ScriptedBatfish(lambda *a: [{"disposition": "ACCEPTED", "text": "", "hops": [{"node": n["src"], "steps": []}]}])
    result = run_path_test(gw, assets(n), n["src"], n["dst"], "TCP", n["port"])
    assert result["decision"] is None
    lines = facts({**result, "run_id": 1}, [])
    assert any(l.startswith("DECIDING POLICY: not identified") for l in lines)


def test_a_permit_whose_policy_cannot_be_named_says_unknown_not_none_matched(n):
    gw = ScriptedBatfish(lambda *a: [firewall_trace("ACCEPTED", node=n["fw"], action="PERMITTED")])   # lookup finds nothing
    result = run_path_test(gw, assets(n), n["src"], n["dst"], "TCP", n["port"])
    assert result["decision"]["policy_id"] is None and result["decision"]["effect"] == "permitted"
    lines = facts({**result, "run_id": 1}, [])
    assert any(l.startswith("DECIDING POLICY: not identified") and n["fw"] in l for l in lines)
    assert not any("none matched" in l for l in lines)                    # "none matched" is the deny wording only


def test_denied_flows_keep_their_deciding_policy(n):
    gw = ScriptedBatfish(lambda *a: [firewall_trace("DENIED_OUT", node=n["fw"], action="DENIED")],
                         {(n["fw"], n["src_ip"], n["dst_ip"]): ("DENY", n["other"], "deny-it")})
    d = run_path_test(gw, assets(n), n["src"], n["dst"], "TCP", n["port"])["decision"]
    assert d["policy_id"] == n["other"] and d["effect"] == "denied"


# ---------------------------------------------------------------- 2. structured policy references of findings
def excess(n, example_flow):
    """A forbidden-access finding: its policy was looked up with the violation's FIRST flow only."""
    return {"violations": [{"code": "REQ-08", "node": n["fw"], "policy": {"policy_id": n["pid"], "policy_name": "allow-all", "action": "PERMIT"},
                            "flows": [example_flow, {**flow(n), "src": "10.99.0.9"}]}]}


def test_a_finding_policy_counts_for_this_flow_only_when_it_was_looked_up_with_this_flow(n):
    assert policy_refs_of(excess(n, flow(n)), flow(n), None) == [
        {"policy_id": n["pid"], "device": n["fw"], "verified_for_this_flow": True, "role": "permitting policy of the violation's example flow"}]
    other_example = {**flow(n), "src": "10.99.0.9"}
    assert policy_refs_of(excess(n, other_example), flow(n), None)[0]["verified_for_this_flow"] is False
    broad = {"requirement_codes": [], "policy": {"policy_id": n["pid"]}}           # a hygiene reading: no flow, no decision point
    assert policy_refs_of(broad, flow(n), n["fw"])[0]["verified_for_this_flow"] is False
    order = {"policy_order": {"firewall": n["fw"], "effective_policy": n["pid"], "later_policy": n["other"]}}
    assert [r["verified_for_this_flow"] for r in policy_refs_of(order, flow(n), None)] == [False, False]


# ---------------------------------------------------------------- 3. the checker, with the evidence a path explanation sees
def evidence(n, outcome="accepted", decided=True):
    dec = {"device": n["fw"], "input_interface": "vlan10", "output_interface": "vlan30", "policy_id": n["pid"], "policy_name": "allow-all",
           "action": "PERMIT", "routes": [], "effect": "permitted" if outcome == "accepted" else "denied"} if decided else None
    return {"flow": {"source": {"id": n["src"], "name": n["src"].upper(), "ip": n["src_ip"]},
                     "destination": {"id": n["dst"], "name": n["dst"].upper(), "ip": n["dst_ip"]}, "protocol": "TCP", "port": n["port"], "start": n["src"]},
            "outcome": outcome, "dispositions": ["ACCEPTED"], "hops": [{"node": n["src"]}, {"node": n["fw"]}, {"node": n["dst"]}],
            "decision": dec, "reason": None, "run_id": 7}


def related(n, relation, verified):
    return [{"id": 61, "type": "excess_access", "relation": relation, "device": n["fw"].upper(),
             "policies": [{"policy_id": n["pid"], "device": n["fw"], "verified_for_this_flow": verified, "role": "permitting policy"}]}]


DEVICES = lambda n: {n["src"], n["dst"], n["fw"], n["other_fw"]}


def test_forbidden_flow_req08_naming_the_verified_policy_is_not_flagged(n):
    """REQ-08 / REQ-16 shape: the AI names the deciding policy correctly; no 'not in the evidence' warning."""
    text = (f"1. Result: SSH from {n['src'].upper()} to {n['dst'].upper()} was allowed. 2. Deciding evidence: policy {n['pid']} on "
            f"{n['fw'].upper()} permitted this flow (outcome code ACCEPTED). 3. Limits: the full rule is not provided.")
    refs = policy_refs(evidence(n), related(n, CAUSE, True))
    assert check_policy_claims(text, evidence(n), refs, DEVICES(n)) == []
    # and the format checks, which now accept the verified permit too
    lines = facts(evidence(n), [])
    assert not any("policy" in p.lower() for p in check_explanation(text, lines, evidence(n)))


def test_the_exact_flow_findings_policy_alone_also_establishes_it(n):
    """Older path results (no permit decision): the exact-flow finding's policy, looked up with this flow, counts."""
    text = f"Policy {n['pid']} on {n['fw'].upper()} permitted this flow."
    refs = policy_refs(evidence(n, decided=False), related(n, CAUSE, True))
    assert refs["deciding"] == {n["pid"]: {n["fw"]}} and check_policy_claims(text, evidence(n, decided=False), refs, DEVICES(n)) == []


def test_req06_a_related_policy_is_context_never_this_flows_decision(n):
    """REQ-06 shape: a required flow passes; a related finding (another flow) names the policy. Naming it as context is
    fine; presenting it as deciding this flow is warned."""
    ev = evidence(n, decided=False)
    refs = policy_refs(ev, related(n, "same requirement, a different tested flow", False))
    assert refs["deciding"] == {} and n["pid"] in refs["context"]
    ok = f"A related finding about another flow mentions policy {n['pid']}; it is not established as deciding this flow."
    assert check_policy_claims(ok, ev, refs, DEVICES(n)) == []
    for bad in (f"Policy {n['pid']} permitted this flow.", f"The traffic was allowed by policy {n['pid']}.",
                f"The deciding policy is {n['pid']}.", f"Policy {n['pid']} is the deciding policy here."):
        problems = check_policy_claims(bad, ev, refs, DEVICES(n))
        assert any(f"presents policy {n['pid']} as deciding this flow" in p for p in problems), (bad, problems)


def test_req07_missing_evidence_stays_unknown_and_saying_so_is_fine(n):
    ev = evidence(n, decided=False)
    refs = policy_refs(ev, [])
    assert check_policy_claims("The analysis did not identify the deciding policy for this flow.", ev, refs, DEVICES(n)) == []
    assert any("not identified" in l for l in facts(ev, []))


@pytest.mark.parametrize("make", [
    lambda n: f"Policy {n['other']}5 permitted this flow.",                                 # invented id
    lambda n: f"Policy {n['other']} on {n['fw'].upper()} permitted this flow.",              # an id from another run / flow
])
def test_invented_or_foreign_policy_ids_are_still_flagged(n, make):
    refs = policy_refs(evidence(n), related(n, CAUSE, True))
    problems = check_policy_claims(make(n), evidence(n), refs, DEVICES(n))
    assert any("which is not in the evidence" in p for p in problems), problems


def test_the_right_policy_on_the_wrong_device_is_flagged(n):
    refs = policy_refs(evidence(n), related(n, CAUSE, True))
    text = f"Policy {n['pid']} on {n['other_fw'].upper()} permitted this flow."
    problems = check_policy_claims(text, evidence(n), refs, DEVICES(n))
    assert any(f"places policy {n['pid']} on {n['other_fw'].upper()}" in p for p in problems), problems


def test_a_policy_named_only_by_an_unrelated_flows_finding_is_context_not_deciding(n):
    """The same policy id verified for ANOTHER flow (a related finding of the same requirement) is not this flow's."""
    refs = policy_refs(evidence(n, decided=False), related(n, CAUSE, False))   # same-flow finding, but looked up with another flow
    assert refs["deciding"] == {} and n["pid"] in refs["context"]


# ---------------------------------------------------------------- 4. through the API: one structured source end to end
from tests.test_ai import FakeLLM  # noqa: E402
from tests.test_ai_path import ask, llm  # noqa: E402,F401
from tests.test_analysis_api import FakeBatfish, fake  # noqa: E402,F401
from tests.test_topology_api import analysed  # noqa: E402


class PermittingBatfish(FakeBatfish):
    """Every flow is ACCEPTED through fw1, permitted by policy 7 (looked up for the exact flow)."""

    def reachability(self, src, dst, start, protocol, port):
        return [firewall_trace("ACCEPTED", node="fw1", in_if="port1", out_if="port2", action="PERMITTED")]

    def test_filters(self, node, filters, start, src, dst, protocol, port):
        return [{"Action": "PERMIT", "Trace": "Matched policy named allow-all: 7"}]


ACCEPTED_OK = ("1. Result: The traffic from PC-A to SRV-1 on TCP/443 was allowed (outcome code ACCEPTED). "
               "2. Deciding evidence: policy 7 (allow-all) on fw1 permitted this flow. "
               "3. Limits: the full rule of policy 7 and live service state are not provided.")


def test_an_accepted_path_names_its_verified_permit_without_a_false_warning(client, make_user, fake, llm):
    llm["llm"] = FakeLLM(ACCEPTED_OK)
    headers, _, run_id = analysed(client, make_user, fake, PermittingBatfish())
    answer = ask(client, headers, run_id).json()
    assert answer["evidence"]["decision"]["policy_id"] == "7" and answer["evidence"]["decision"]["effect"] == "permitted"
    assert answer["passed"], answer["problems"]                                   # before the fix: "policy 7 … not in the evidence"
    prompt = llm["llm"].calls[0]["messages"][1]["content"]
    assert "DECIDING POLICY: 7 (allow-all) on fw1, which permitted this exact flow in this run" in prompt


def test_an_accepted_path_still_flags_an_invented_policy(client, make_user, fake, llm):
    llm["llm"] = FakeLLM(ACCEPTED_OK.replace("policy 7 (allow-all) on fw1", "policy 75 on fw1"), ACCEPTED_OK)
    headers, _, run_id = analysed(client, make_user, fake, PermittingBatfish())
    answer = ask(client, headers, run_id).json()
    assert answer["attempts"] == 2                                               # the first answer was rejected ...
    retry = llm["llm"].calls[1]["messages"][1]["content"]
    assert "It mentions policy 75, which is not in the evidence." in retry       # ... for the invented id
