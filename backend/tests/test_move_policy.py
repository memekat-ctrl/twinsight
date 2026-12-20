"""Slice 2 — the move_policy repair, the explicit-action insert, and their safeguards.

- move_policy moves the WHOLE `edit … next` block next to another policy: ids and every line of every block unchanged,
  line endings kept; missing ids, a missing target, a self-move, no target, two targets and a no-op are refused.
- set_action on a policy with no action line (FortiOS default: deny) inserts `set action accept` where the device
  prints it; setting deny there is refused because it changes nothing.
- A candidate built from the move is simulated like any other: every requirement is compared before and after, and a
  move that opens forbidden traffic is reported as a side effect, never as "fix works".
- AI proposals for an order-blocked finding may only be a move; a rationale that calls it a proven fix is withheld.
- The AI explanation facts state the policy order; an answer that says the order is unknown is rejected.

Fixtures are the invented firewalls of test_policy_order_block (two devices, different ids and names)."""
import json

import pytest

from app.services import config_edit as ce
from app.services.ai_explain import Facts, ORDER_BLOCK, check_explanation
from app.services.ai_propose import parse_reply, rationale_problems, render_prompt
from app.services.plain import plain_change
from app.services.policy_order_block import TYPE
from tests.fakes import firewall_trace
from tests.test_ai import FakeLLM
from tests.test_ai_propose import llm  # noqa: F401
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_policy_order_block import A, B, FW_A, FW_B, FW_PKG, UNNAMED, NAMED, denied_trace, packet


# ================================================================ 1. move_policy on the configuration text
def blocks(text):
    lines, _ = ce._lines(text)
    sec = ce._section(lines, "firewall policy")
    return {pid: lines[s:e + 1] for pid, (s, e) in ce._edits(lines, sec).items()}


@pytest.mark.parametrize("fw", [A, B], ids=["fw-a", "fw-b"])
@pytest.mark.parametrize("nl", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_move_before_keeps_every_block_and_id_and_the_line_endings(fw, nl):
    text = fw["text"].replace("\n", nl)
    assert ce.fortios_policy_order(text) == [fw["x"], fw["y"]]
    new, problems = ce.fortios_policy_change(text, "move_policy", fw["y"], before=fw["x"])
    assert problems == [] and ce.fortios_policy_order(new) == [fw["y"], fw["x"]]
    assert blocks(new) == blocks(text)                                   # same ids, same block text
    assert ("\r\n" in new) == (nl == "\r\n") and new.count("\r") == text.count("\r")
    assert new.replace(nl, "\n").count("\n") == text.replace(nl, "\n").count("\n")   # nothing added or lost
    outside = lambda t: t[:t.index("config firewall policy")] + t[t.index("config router static"):]
    assert outside(new) == outside(text)                                 # everything outside the section untouched
    back, problems = ce.fortios_policy_change(new, "move_policy", fw["x"], before=fw["y"])
    assert problems == [] and back == text                               # the reverse move restores the exact bytes


def test_move_after_and_a_three_policy_section():
    three = FW_A.replace("    edit 6\n", '    edit 7\n        set srcintf "lan2"\n        set dstintf "uplink1"\n        set srcaddr "all"\n'
                                        '        set dstaddr "all"\n        set action deny\n        set schedule "always"\n        set service "ALL"\n    next\n    edit 6\n')
    assert ce.fortios_policy_order(three) == ["5", "7", "6"]
    new, p = ce.fortios_policy_change(three, "move_policy", "6", before="7")
    assert p == [] and ce.fortios_policy_order(new) == ["5", "6", "7"] and blocks(new) == blocks(three)
    new, p = ce.fortios_policy_change(three, "move_policy", "5", after="7")
    assert p == [] and ce.fortios_policy_order(new) == ["7", "5", "6"] and blocks(new) == blocks(three)
    new, p = ce.fortios_policy_change(three, "move_policy", "5", after="6")
    assert p == [] and ce.fortios_policy_order(new) == ["7", "6", "5"]
    new, p = ce.fortios_policy_change(three, "move_policy", "6", before="5")
    assert p == [] and ce.fortios_policy_order(new) == ["6", "5", "7"]


def test_blank_lines_inside_a_block_travel_with_it():
    """Analysis configs keep original line numbers by blanking excluded lines; a moved block keeps its blank lines."""
    gapped = FW_A.replace('        set name "WS_TO_APP"\n', '        set name "WS_TO_APP"\n\n\n')
    new, p = ce.fortios_policy_change(gapped, "move_policy", "6", before="5")
    assert p == [] and blocks(new)["6"] == blocks(gapped)["6"] and "" in blocks(new)["6"]
    assert len(new.splitlines()) == len(gapped.splitlines())


@pytest.mark.parametrize("kwargs,message", [
    (dict(policy_id="9", before="5"), "Policy 9 does not exist"),
    (dict(policy_id="6", before="9"), "Policy 9 (the move target) does not exist"),
    (dict(policy_id="6", before="6"), "cannot be moved relative to itself"),
    (dict(policy_id="6"), "exactly one target"),
    (dict(policy_id="6", before="5", after="5"), "exactly one target"),
    (dict(policy_id="6", after="5"), "already directly after policy 5: the change would do nothing"),
    (dict(policy_id="5", before="6"), "already directly before policy 6: the change would do nothing"),
])
def test_invalid_moves_are_refused_with_the_reason_and_nothing_is_written(kwargs, message):
    new, problems = ce.fortios_policy_change(FW_A, "move_policy", **kwargs)
    assert new is None and len(problems) == 1 and message in problems[0]


def test_a_move_on_a_non_fortigate_or_without_a_policy_section_is_refused():
    assert ce.fortios_policy_change("hostname sw\ninterface Gi0/1\n!\nend\n", "move_policy", "6", before="5")[1] == \
        ["Policy 6 does not exist in this firewall's configuration."]


# ================================================================ 2. set_action on a policy with no action line
def test_accept_is_inserted_where_fortios_prints_it_and_deny_is_refused_as_a_no_op():
    new, p = ce.fortios_policy_change(FW_A, "set_action", "5", action="accept")
    assert p == []
    block = blocks(new)["5"]
    i = block.index("        set action accept")
    assert block[i - 1] == '        set dstaddr "all"' and block[i + 1] == '        set schedule "always"'
    assert blocks(new)["6"] == blocks(FW_A)["6"] and len(new.splitlines()) == len(FW_A.splitlines()) + 1
    new, p = ce.fortios_policy_change(FW_A, "set_action", "5", action="deny")
    assert new is None and p == ["Policy 5 has no 'action' line, which FortiOS treats as deny: setting deny would do nothing."]


def test_insert_position_without_dstaddr_and_with_crlf_and_the_existing_replace_still_works():
    bare = FW_A.replace('        set srcaddr "all"\n        set dstaddr "all"\n        set schedule "always"\n        set service "ALL"\n    next\n    edit 6',
                        '        set schedule "always"\n        set service "ALL"\n    next\n    edit 6')
    new, p = ce.fortios_policy_change(bare, "set_action", "5", action="accept")
    block = blocks(new)["5"]
    assert p == [] and block[block.index("        set action accept") + 1] == '        set schedule "always"'
    empty = FW_A.replace(FW_A[FW_A.index("    edit 5\n") + len("    edit 5\n"):FW_A.index("    next\n    edit 6")], "")
    new, p = ce.fortios_policy_change(empty, "set_action", "5", action="accept")
    assert p == [] and blocks(new)["5"] == ["    edit 5", "        set action accept", "    next"]
    crlf = FW_A.replace("\n", "\r\n")
    new, p = ce.fortios_policy_change(crlf, "set_action", "5", action="accept")
    assert p == [] and "\r\n        set action accept\r\n" in new and "\n" not in new.replace("\r\n", "")
    new, p = ce.fortios_policy_change(FW_A, "set_action", "6", action="deny")      # the existing line is replaced, as before
    assert p == [] and "        set action deny" in blocks(new)["6"] and "        set action accept" not in blocks(new)["6"]
    assert ce.fortios_policy_change(FW_A, "set_action", "6", action="accept")[1] == ["Policy 6 already has action accept: the change would do nothing."]


def test_plain_wording_of_the_new_change():
    assert plain_change({"type": "firewall_policy", "operation": "move_policy", "device": "edge-fw-a", "policy_id": "6", "before": "5"}) == \
        "Move policy 6 above policy 5 on edge-fw-a"
    assert plain_change({"type": "firewall_policy", "operation": "move_policy", "device": "edge-fw-a", "policy_id": "6", "after": "5"}) == \
        "Move policy 6 below policy 5 on edge-fw-a"


# ================================================================ 3. the candidate, simulated and compared
class OrderAwareEngine:
    """Decides REQ-01 (TCP/443, allow) and REQ-02 (TCP/22, deny) from the ORDER of the loaded firewall configuration:
    policy 5 first → both denied by the unnamed policy 5; policy 6 first → 443 accepted by policy 6, and 22 accepted by
    policy 6 too when its service is ALL (the broad variant), else denied by policy 5. The exact lookup agrees."""

    def __init__(self, base):
        self.base = base
        self.order, self.broad = [], False

    def __getattr__(self, name):
        return getattr(self.base, name)

    def load_snapshot(self, network, snapshot, network_dir):
        self.base.load_snapshot(network, snapshot, network_dir)
        from pathlib import Path
        text = (Path(network_dir) / "configs" / "edge-fw-a.cfg").read_text()
        self.order, self.broad = ce.fortios_policy_order(text), any('set service "ALL"' in l for l in blocks(text)["6"])

    def _decision(self, port):
        if self.order[0] == "6" and (port == 443 or self.broad):
            return "PERMIT", "6"
        return "DENY", "5"

    def reachability(self, src, dst, start, protocol, port):
        fw = {**A, "src": src, "dst": dst, "port": port}
        action, _pid = self._decision(port)
        if action == "DENY":
            return [denied_trace(fw, protocol, packet(fw, protocol))]
        t = firewall_trace("ACCEPTED", node="edge-fw-a", in_if="lan2", out_if="uplink1", action="PERMITTED")
        next(s for h in t["hops"] for s in h["steps"] if s["action"] == "PERMITTED")["packet"] = packet(fw, protocol)
        return [t]

    def test_filter_packet(self, node, filter_name, start, pkt):
        action, pid = self._decision(pkt["dstPort"])
        trace = UNNAMED.format(id=pid, src=pkt["srcIp"]) if pid == "5" else NAMED.format(name="WS_TO_APP", id=pid, src=pkt["srcIp"])
        return [{"Action": action, "Line_Content": "line:11", "Trace": trace, "Filter_Name": filter_name}]

    def test_filters(self, *args):
        return [{"Action": "PERMIT", "Trace": "Matched policy named WRONG: 999"}]


def order_blocked_package(broad=False):
    from tests.package_factory import package_files
    files = package_files()
    files["package/assets.json"]["assets"].append(
        {"id": "edge-fw-a", "display_name": "EDGE-FW-A", "batfish_node": "edge-fw-a", "config_file": "network/configs/edge-fw-a.cfg",
         "interfaces": ["lan2", "uplink1"], "zone": "Perimeter"})
    files["package/requirements.json"]["access"].append(
        {"id": "REQ-02", "sources": ["users"], "destinations": ["srv-1"], "ip_protocols": ["TCP"], "destination_ports": [22],
         "expected": "deny", "enforced_by": []})
    text = FW_PKG.replace('set service "APP-9443" "PING-REQ"', 'set service "ALL"') if broad else FW_PKG
    files["package/network/configs/edge-fw-a.cfg"] = text
    return files


MOVE = {"type": "firewall_policy", "device": "edge-fw-a", "operation": "move_policy", "policy_id": "6", "before": "5"}


def analysed_order_block(client, make_user, fake, broad=False):
    fake["bf"] = OrderAwareEngine(fake["bf"])
    headers, snapshot = sign_in_and_upload(client, make_user, files=order_blocked_package(broad))
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    findings = client.get(f"/runs/{run_id}/findings").json()
    [finding] = [f for f in findings if f["type"] == TYPE]
    by_code = {r["code"]: r["status"] for r in client.get(f"/runs/{run_id}/requirements").json()}
    assert by_code == {**by_code, "REQ-01": "fail", "REQ-02": "pass"}
    return headers, snapshot, run_id, finding


def test_the_move_is_simulated_and_every_requirement_is_compared(client, make_user, fake):
    headers, snapshot, run_id, finding = analysed_order_block(client, make_user, fake)
    candidate = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": MOVE}).json()
    assert candidate["validation"] == "valid", candidate
    [changed] = candidate["changed_files"]
    assert changed["file"] == "network/configs/edge-fw-a.cfg" and "-    edit 5" in changed["diff"] and "+    edit 5" in changed["diff"]
    assert "edit 6" not in "".join(l for l in changed["diff"].splitlines() if l.startswith(("+", "-")) and not l.startswith(("+++", "---")))
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["candidate_run"]["status"] == "done" and view["result_state"] == "verified"
    comparison = view["comparison"]
    assert comparison["groups"]["fixed"] == ["REQ-01"] and comparison["target_result"] == "pass"
    assert "REQ-02" in comparison["groups"]["unchanged"] and comparison["groups"]["newly_failing"] == [] and comparison["new_faults"] == []
    # After the move the catch-all deny (policy 5: all / all / ALL) is a LATER matching policy. Since 2 Dec that is the
    # ordinary rule order, not a configuration concern (it only restates the implicit deny), so the verified move is
    # reported as "fix works" and no hypothetical "if policy 6 changes" advisory is raised.
    assert comparison["verdict"] == "fix_works"
    assert comparison["new_concerns"] == [] and comparison["new_faults"] == []
    rows = {r["code"]: r for r in comparison["requirements"]}
    assert rows["REQ-01"]["target"] is True and rows["REQ-02"]["target"] is False
    # the issue closes only because REQ-01's recorded flow was re-tested and accepted in the candidate's run
    issues = client.get(f"/candidates/{candidate['id']}/issues").json()["issues"]
    [issue] = [i for i in issues if i["type"] == TYPE]
    assert issue["status"] == "closed" and any("is now accepted" in e for e in issue["evidence"])
    assert any("policy 6 is now the first policy" in e for e in issue["evidence"])
    # the original run's finding and results are untouched
    assert client.get(f"/runs/{run_id}/findings").json()[0]["id"] == finding["id"]
    assert {r["code"]: r["status"] for r in client.get(f"/runs/{run_id}/requirements").json()}["REQ-01"] == "fail"


def test_a_move_that_opens_forbidden_traffic_is_a_side_effect_never_a_fix(client, make_user, fake):
    headers, snapshot, run_id, finding = analysed_order_block(client, make_user, fake, broad=True)
    candidate = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": MOVE}).json()
    assert candidate["validation"] == "valid"
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    comparison = client.get(f"/candidates/{candidate['id']}").json()["comparison"]
    assert comparison["verdict"] == "fix_has_side_effects"
    assert comparison["groups"]["fixed"] == ["REQ-01"] and comparison["groups"]["newly_failing"] == ["REQ-02"]
    issues = client.get(f"/candidates/{candidate['id']}/issues").json()["issues"]
    assert any(i["type"] == "excess_access" and "REQ-02" in i["requirement_codes"] for i in issues)   # the new fault is shown


def test_invalid_moves_through_the_api_are_rejected_candidates_that_cannot_run(client, make_user, fake):
    headers, snapshot, run_id, finding = analysed_order_block(client, make_user, fake)
    bad = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": {**MOVE, "before": "99"}}).json()
    assert bad["validation"] == "rejected" and bad["changed_files"] == [] and "Policy 99 (the move target) does not exist" in bad["validation_notes"][0]
    assert client.post(f"/candidates/{bad['id']}/simulate", headers=headers).status_code in (400, 409, 422)
    none = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": {k: v for k, v in MOVE.items() if k != "before"}}).json()
    assert none["validation"] == "rejected" and "exactly one target" in none["validation_notes"][0]
    assert client.post(f"/findings/{finding['id']}/candidates", headers=headers,
                       json={"change": {**MOVE, "operation": "swap_policy"}}).status_code == 422


# ================================================================ 4. AI proposal safeguards
def test_only_a_move_is_accepted_for_an_order_blocked_finding_and_certainty_is_withheld():
    allowed = ["firewall_policy"]
    good = json.dumps({"rationale": "Test moving policy 6 above policy 5 as a candidate.", "change": MOVE})
    change, rationale, problems = parse_reply(good, allowed, ORDER_BLOCK)
    assert problems == [] and change["operation"] == "move_policy" and change["before"] == "5" and rationale_problems(rationale, ORDER_BLOCK) == []
    wrong = json.dumps({"rationale": "x", "change": {"type": "firewall_policy", "device": "edge-fw-a", "operation": "set_action",
                                                     "policy_id": "5", "action": "deny"}})
    change, _, problems = parse_reply(wrong, allowed, ORDER_BLOCK)
    assert change is None and "only applicable operation is move_policy" in problems[0]
    change, _, problems = parse_reply(wrong, allowed, "policy_deny")                 # other findings keep every operation
    assert problems == [] and change["operation"] == "set_action"
    certain = "Move policy 2 above policy 1 on ts-fw1 to ensure the specific accept rule is evaluated first, thereby allowing the required TCP/8000 traffic."
    [problem] = rationale_problems(certain, ORDER_BLOCK)
    assert "presents the move as a proven fix" in problem and "thereby allowing" in problem
    assert rationale_problems("Moving policy 6 above policy 5 will restore access.", ORDER_BLOCK)
    assert rationale_problems(certain, "policy_deny") == []
    prompt = render_prompt(["FINDING TYPE: x"], allowed, {}, ORDER_BLOCK)
    assert "only applicable operation is move_policy" in prompt and "Do not propose creating" in prompt and '"move_policy"' in prompt


def test_ai_proposals_through_the_api_move_only_and_withhold_a_certain_sentence(client, make_user, fake, llm):
    from app.services.ai_propose import OPERATIONS
    headers, snapshot, run_id, finding = analysed_order_block(client, make_user, fake)
    wrong = json.dumps({"rationale": "Set policy 5 to deny.", "change": {"type": "firewall_policy", "device": "edge-fw-a",
                                                                          "operation": "set_action", "policy_id": "5", "action": "deny"}})
    certain = json.dumps({"rationale": "Move policy 6 above policy 5, thereby allowing the required traffic.", "change": MOVE})
    # attempt 1: the wrong operation is refused and explained; attempt 2: the move is valid, its sentence is withheld
    llm["llm"] = FakeLLM(wrong, certain)
    candidate = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers).json()
    assert candidate["proposed_by"] == "ai" and candidate["validation"] == "valid" and {k: candidate["change"][k] for k in MOVE} == MOVE
    assert candidate["ai"]["rationale"] is None and candidate["ai"]["attempts"] == 2
    assert "thereby allowing" in candidate["ai"]["rationale_rejected"]["text"]
    assert "proven fix" in candidate["ai"]["rationale_rejected"]["problems"][0]
    retry = llm["llm"].calls[1]["messages"][1]["content"]
    assert "only applicable operation is move_policy" in retry
    prompt = llm["llm"].calls[0]["messages"][1]["content"]
    assert "POLICY ORDER ON edge-fw-a: policy 5 then policy 6" in prompt and "CANDIDATE REPAIR (NOT VERIFIED)" in prompt
    assert set(OPERATIONS) == {TYPE}
    # a sober sentence is kept as it is
    llm["llm"] = FakeLLM(json.dumps({"rationale": "Test moving policy 6 above policy 5 as a candidate.", "change": MOVE}))
    candidate = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "valid" and candidate["ai"]["rationale"] == "Test moving policy 6 above policy 5 as a candidate."
    assert "rationale_rejected" not in candidate["ai"]
    # two wrong operations in a row: a rejected AI candidate, nothing written
    llm["llm"] = FakeLLM(wrong, wrong)
    candidate = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "rejected" and candidate["changed_files"] == [] and "only applicable operation" in candidate["validation_notes"][0]


# ================================================================ 5. AI explanation: the order is established
def test_the_explanation_facts_state_the_order_and_an_unknown_order_claim_is_rejected(db_factory):
    from app.models import Finding
    from app.services.ai_explain import build_facts
    from app.services.policy_order_block import upgrade_policy_denies
    from tests.test_policy_order_block import diagnosed
    f, _ = diagnosed(A, code="REQ-9")
    [g] = upgrade_policy_denies([f], {A["node"]: FW_A})
    with db_factory() as db:
        facts = build_facts(db, Finding(type=g["type"], title=g["title"], summary=g["summary"], evidence=g["evidence"], asset_id=None))
    assert any(l.startswith("POLICY ORDER ON edge-fw-a: policy 5 then policy 6 (configuration order, confirmed against the traffic analysis). "
                            "The order is established") for l in facts.lines)
    icmp, _ = diagnosed(A, proto="ICMP", code="REQ-10")
    [merged] = upgrade_policy_denies([f, icmp], {A["node"]: FW_A})
    with db_factory() as db:
        lines = build_facts(db, Finding(type=merged["type"], title=merged["title"], summary=merged["summary"], evidence=merged["evidence"], asset_id=None)).lines
    assert f"TESTED FLOW: {A['src']} -> {A['dst']} TCP/9443" in lines and f"TESTED FLOW (also blocked, REQ-10): {A['src']} -> {A['dst']} ICMP" in lines
    good = ("**WHAT HAPPENED:** REQ-9 is denied at EDGE-FW-A by policy 5, which comes first; policy 6 (WS_TO_APP) would accept it but is never reached.\n"
            "**SUGGESTED NEXT STEP:** Test moving policy 6 above policy 5 as a candidate and compare every requirement before and after.")
    assert check_explanation(good, facts) == []
    hedged = good.replace("and compare every requirement before and after", "; note the facts do not provide the full rule order")
    [problem] = [p for p in check_explanation(hedged, facts) if "order is not established" in p]
    assert "POLICY ORDER" in problem
    assert any("order is not established" in p for p in check_explanation(good.replace("is never reached", "is never reached, although the policy order is unknown"), facts))
    assert not any("order" in p for p in check_explanation(good.replace("compare every requirement", "compare every requirement (the effect of the move is not known yet)"), facts))
