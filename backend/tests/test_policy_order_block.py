"""Policy order that blocks required access (Slice 1).

1. The engine's filter trace names an UNNAMED policy as "Matched policy 1" (no "named NAME:" part). That is read as
   policy 1, so a verified deny is a policy_deny finding — never "no firewall policy permits it". Named policies and the
   earlier wording are unchanged.
2. When the firewall's own configuration shows a LATER policy that is a definite match with action accept, the finding
   becomes policy_order_blocks_access, naming both policies and a CANDIDATE repair. Anything the static model cannot
   establish keeps the plain policy_deny.
3. The issue closes only when the affected requirements' flows are re-tested and accepted; a changed order alone closes
   nothing, and an unknown result is Not confirmed.
4. The AI explanation states that the allow rule exists but is not reached; advice to create a rule, or a claim that
   the move is a fix, is rejected by the automatic check.

Two sanitised FortiOS fixtures with different device names, interfaces, subnets, ids (the later policy's id is lower
than the earlier one's in the second, so configuration order — not id order — is what counts) and service names.
Trace strings are the engine's real forms. No lab names or exports are used."""
import pytest

from app.services.ai_explain import ORDER_BLOCK, Facts, build_facts, check_explanation
from app.services.diagnosis import LOOKUP_VERIFIED, diagnose, policy_from_trace
from app.services.issues import VersionView, confirm, evaluate_chain, group_rows, issue_key
from app.services.policy_order_block import TYPE, later_accepting_policy, upgrade, upgrade_policy_denies
from tests.fakes import ScriptedBatfish, firewall_trace
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401  (the API fixtures, as the other suites import them)
from tests.test_masked import view_with

# ---------------------------------------------------------------- fixtures: two firewalls, same fault, nothing shared by name
FW_A = """config system interface
    edit "lan2"
        set ip 10.90.10.1 255.255.255.0
        set type physical
    next
    edit "uplink1"
        set ip 10.90.255.1 255.255.255.252
        set type physical
    next
end
config firewall address
    edit "all"
    next
    edit "WS-CLIENT"
        set subnet 10.90.10.25 255.255.255.255
    next
    edit "APP-SERVER"
        set subnet 10.90.20.40 255.255.255.255
    next
end
config firewall service custom
    edit "ALL"
        set category "General"
        set protocol IP
    next
    edit "PING-REQ"
        set protocol ICMP
        set icmptype 8
        unset icmpcode
    next
    edit "APP-9443"
        set tcp-portrange 9443
    next
end
config firewall policy
    edit 5
        set srcintf "lan2"
        set dstintf "uplink1"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
    edit 6
        set name "WS_TO_APP"
        set srcintf "lan2"
        set dstintf "uplink1"
        set srcaddr "WS-CLIENT"
        set dstaddr "APP-SERVER"
        set action accept
        set schedule "always"
        set service "APP-9443" "PING-REQ"
    next
end
config router static
    edit 1
        set dst 10.90.20.0 255.255.255.0
        set gateway 10.90.255.2
        set device "uplink1"
    next
end
"""
A = {"node": "edge-fw-a", "in": "lan2", "out": "uplink1", "x": "5", "y": "6", "y_name": "WS_TO_APP",
     "src": "10.90.10.25", "dst": "10.90.20.40", "port": 9443, "text": FW_A}

FW_B = (FW_A.replace("lan2", "inside").replace("uplink1", "outside").replace("10.90.", "172.21.")
        .replace("WS-CLIENT", "KIOSK").replace("APP-SERVER", "TICKET-SRV").replace("WS_TO_APP", "kiosk-ticketing")
        .replace("APP-9443", "TICKET-7001").replace("9443", "7001").replace("PING-REQ", "echo-only")
        .replace("    edit 5\n", "    edit 12\n").replace("    edit 6\n", "    edit 3\n"))
B = {"node": "branch-gw", "in": "inside", "out": "outside", "x": "12", "y": "3", "y_name": "kiosk-ticketing",
     "src": "172.21.10.25", "dst": "172.21.20.40", "port": 7001, "text": FW_B}

# the engine's two trace forms, as recorded from a real run (addresses replaced)
UNNAMED = "Matched policy {id}\n  - Matched source address\n    - source IP {src} permitted by address all\n  - Matched service ALL"
NAMED = "Matched policy named {name}: {id}\n  - Matched source address\n    - source IP {src} permitted by address X"


def packet(fw, proto="TCP", icmp_type=8):
    base = {"srcIp": fw["src"], "dstIp": fw["dst"], "ipProtocol": proto, "ingressNode": "client", "packetLength": 512,
            "srcPort": 49152 if proto == "TCP" else 0, "dstPort": fw["port"] if proto == "TCP" else 0,
            "tcpFlagsSyn": 1 if proto == "TCP" else 0, "tcpFlagsAck": 0, "icmpVar": icmp_type if proto == "ICMP" else 0,
            "icmpCode": 0, "dscp": 0, "ecn": 0, "fragmentOffset": 0}
    return base


def denied_trace(fw, proto="TCP", pkt=None):
    """client -> firewall: received on `in`, routed out `out`, denied by the outgoing filter (packet recorded there)."""
    t = firewall_trace("DENIED_OUT", node=fw["node"], in_if=fw["in"], out_if=fw["out"],
                       routes=[f"static (Network: {fw['dst'].rsplit('.', 1)[0]}.0/24, Next Hop: ip x)"])
    filt = next(s for h in t["hops"] for s in h["steps"] if s["action"] == "DENIED")
    if pkt is not None:
        filt["packet"] = pkt
    return t


def flow(fw, trace, proto="TCP"):
    return {"src": fw["src"], "dst": fw["dst"], "src_label": "CLIENT-PC", "dst_label": "APP-HOST", "start": "client-pc",
            "protocol": proto, "port": fw["port"] if proto == "TCP" else None,
            "dispositions": [trace["disposition"]], "traces": [trace]}


class ExactDenyGateway:
    """The exact lookup answers an UNNAMED deny policy; the legacy lookup answers something else on purpose."""

    def __init__(self, fw, trace_text=None):
        self.fw, self.trace_text = fw, trace_text or UNNAMED.format(id=fw["x"], src=fw["src"])
        self.exact_calls = []

    def test_filter_packet(self, node, filter_name, start, pkt):
        self.exact_calls.append((node, filter_name, start))
        return [{"Action": "DENY", "Line_Content": "line:11", "Trace": self.trace_text, "Filter_Name": filter_name}]

    def test_filters(self, *args):
        return [{"Action": "PERMIT", "Trace": "Matched policy named WRONG: 999"}]


def diagnosed(fw, proto="TCP", pkt="auto", code="REQ-9", gateway=None):
    pkt = packet(fw, proto) if pkt == "auto" else pkt
    trace = denied_trace(fw, proto, pkt)
    gw = gateway or ExactDenyGateway(fw)
    [f] = diagnose(gw, {code: {"status": "fail", "flows": [flow(fw, trace, proto)]}}, {code: "allow"})
    return f, gw


# ================================================================ 1. the unnamed-policy trace form
def test_both_trace_forms_are_read_and_nothing_else_is():
    assert policy_from_trace(UNNAMED.format(id="1", src="10.0.0.1")) == ("1", None)
    assert policy_from_trace(NAMED.format(name="WS_TO_APP", id="2", src="10.0.0.1")) == ("2", "WS_TO_APP")
    assert policy_from_trace("Matched policy named 'spaced name' : 44") == ("44", "spaced name")
    assert policy_from_trace("No policy matched (implicit deny)") == (None, None)
    assert policy_from_trace("") == (None, None) and policy_from_trace(None) == (None, None)


@pytest.mark.parametrize("fw", [A, B], ids=["fw-a", "fw-b"])
def test_an_unnamed_verified_deny_is_policy_deny_not_no_policy_permits(fw):
    f, gw = diagnosed(fw)
    assert f["type"] == "policy_deny" and f["grouping_key"] == f"{fw['node']}:policy:{fw['x']}"
    assert f["evidence"]["policy"] == {**f["evidence"]["policy"], "policy_id": fw["x"], "policy_name": None, "action": "DENY"}
    assert f["evidence"]["policy"]["lookup"]["status"] == LOOKUP_VERIFIED and gw.exact_calls   # the exact path was used
    assert f"by policy {fw['x']}." in f["summary"] and "(" not in f["summary"].split(" by ")[1]   # no empty "()" for no name
    assert "no firewall policy permits" not in f["summary"]


def test_the_legacy_lookup_reads_an_unnamed_policy_too():
    bf = ScriptedBatfish(None)
    bf.test_filters = lambda *a: [{"Action": "DENY", "Trace": UNNAMED.format(id="1", src=A["src"])}]
    f, _ = diagnosed(A, pkt=None, gateway=bf)                      # no packet at the step → legacy path
    assert f["type"] == "policy_deny" and f["evidence"]["policy"]["policy_id"] == "1"
    assert f["evidence"]["policy"]["lookup"]["status"] == "legacy"


def test_named_policy_behaviour_is_unchanged():
    f, _ = diagnosed(A, gateway=ExactDenyGateway(A, NAMED.format(name="block-web", id="7", src=A["src"])))
    assert f["type"] == "policy_deny" and f["evidence"]["policy"]["policy_name"] == "block-web"
    assert "by policy 7 (block-web)." in f["summary"]
    bf = ScriptedBatfish(None, {("i-fw", "10.10.30.10", "10.10.40.10"): ("DENY", "40", "allow-app-db")})
    [g] = diagnose(bf, {"REQ-05": {"status": "fail", "flows": [{"src": "10.10.30.10", "dst": "10.10.40.10", "src_label": "APP-S",
                                                                 "dst_label": "DB-S", "start": "app-s", "protocol": "TCP", "port": 1433,
                                                                 "dispositions": ["DENIED_OUT"], "traces": [firewall_trace("DENIED_OUT")]}]}},
                   {"REQ-05": "allow"})
    assert g["type"] == "policy_deny" and "policy 40 (allow-app-db)" in g["summary"]   # the test from test_diagnosis, still true


# ================================================================ 2. the policy-order finding (HTTP-like and ICMP)
@pytest.mark.parametrize("fw", [A, B], ids=["fw-a", "fw-b"])
def test_tcp_access_blocked_by_order_becomes_the_order_finding(fw):
    f, _ = diagnosed(fw, code="REQ-9")
    diag = {}
    labelled = {"REQ-9": {"flows": [{"src": fw["src"], "dst": fw["dst"], "protocol": "TCP", "port": fw["port"],
                                     "src_label": "CLIENT-PC", "dst_label": "APP-HOST"}]}}
    [g] = upgrade_policy_denies([f], {fw["node"]: fw["text"]}, labelled, diag)
    assert g["type"] == TYPE and g["node"] == fw["node"] and diag["kept_policy_deny"] == []
    assert g["grouping_key"] == f"{fw['node']}:policy-order-block:{fw['x']}:{fw['y']}"
    assert g["title"] == "Required access blocked by policy order"
    s = g["summary"]
    assert s.startswith(f"REQ-9: CLIENT-PC → APP-HOST TCP/{fw['port']} is blocked at {fw['node'].upper()} by policy {fw['x']}, which comes first.")
    assert f"A later policy, policy {fw['y']} ({fw['y_name']}), matches the same traffic and would accept it, but is never reached." in s
    assert f"Candidate repair: test moving policy {fw['y']} above policy {fw['x']} in Simulation Lab" in s
    assert "compare every requirement before and after" in s and "not verified until" in s
    assert "safe" not in s.lower() and "will fix" not in s.lower()
    order = g["evidence"]["policy_order"]
    assert (order["firewall"], order["effective_policy"], order["later_policy"], order["later_name"]) == (fw["node"], fw["x"], fw["y"], fw["y_name"])
    assert order["effective_action"] == "deny" and order["later_action"] == "accept" and order["between"] == [] and order["cross_check"] == "agrees"
    assert order["flows"][0] == {**order["flows"][0], "code": "REQ-9", "in_iface": fw["in"], "out_iface": fw["out"], "port": fw["port"]}
    assert g["evidence"]["candidate_repair"] == {**g["evidence"]["candidate_repair"], "operation": "move_policy", "device": fw["node"],
                                                 "policy_id": fw["y"], "before": fw["x"]}
    # the traffic-analysis evidence is carried over untouched
    assert g["evidence"]["policy"] == f["evidence"]["policy"] and g["evidence"]["decision_point"] == f["evidence"]["decision_point"]
    assert g["evidence"]["trace"] == f["evidence"]["trace"] and g["evidence"]["requirement_codes"] == ["REQ-9"]


@pytest.mark.parametrize("fw", [A, B], ids=["fw-a", "fw-b"])
def test_icmp_access_blocked_by_order_uses_the_recorded_echo_request_type(fw):
    f, _ = diagnosed(fw, proto="ICMP", code="REQ-10")
    [g] = upgrade_policy_denies([f], {fw["node"]: fw["text"]})
    assert g["type"] == TYPE and g["evidence"]["policy_order"]["flows"][0]["icmp_type"] == 8
    # without the analysis's labelled flow record the addresses themselves are shown (never a guessed label)
    assert f"REQ-10: {fw['src']} → {fw['dst']} ICMP is blocked at {fw['node'].upper()} by policy {fw['x']}" in g["summary"]
    # a recorded packet of another ICMP type does not match the echo-only service: plain policy_deny, reason recorded
    f2, _ = diagnosed(fw, proto="ICMP", pkt=packet(fw, "ICMP", icmp_type=3), code="REQ-10")
    diag = {}
    [kept] = upgrade_policy_denies([f2], {fw["node"]: fw["text"]}, None, diag)
    assert kept["type"] == "policy_deny" and "no later policy matches" in diag["kept_policy_deny"][0]["reason"]
    # and without any recorded ICMP type the echo-only service cannot be judged: nothing is claimed
    f3, _ = diagnosed(fw, proto="ICMP", pkt={**packet(fw, "ICMP"), "icmpVar": None}, code="REQ-10")
    diag = {}
    [kept] = upgrade_policy_denies([f3], {fw["node"]: fw["text"]}, None, diag)
    assert kept["type"] == "policy_deny" and "could not be evaluated statically" in diag["kept_policy_deny"][0]["reason"]


def test_two_requirements_blocked_by_the_same_order_are_one_finding_and_one_issue():
    """One fault, one finding: the TCP and ICMP requirements blocked by the same order on the same firewall."""
    from app.services.flow_evidence import finding_flows
    http, _ = diagnosed(A, code="REQ-9")
    icmp, _ = diagnosed(A, proto="ICMP", code="REQ-10")
    labelled = {c: {"flows": [{"src": A["src"], "dst": A["dst"], "protocol": p, "port": A["port"] if p == "TCP" else None,
                               "src_label": "CLIENT-PC", "dst_label": "APP-HOST"}]} for c, p in (("REQ-9", "TCP"), ("REQ-10", "ICMP"))}
    [g] = upgrade_policy_denies([http, icmp], {A["node"]: A["text"]}, labelled)
    assert g["type"] == TYPE and g["evidence"]["requirement_codes"] == ["REQ-10", "REQ-9"]
    assert g["summary"].startswith("REQ-10, REQ-9: CLIENT-PC → APP-HOST TCP/9443 and ICMP are blocked at EDGE-FW-A by policy 5, which comes first.")
    assert "Candidate repair: test moving policy 6 above policy 5" in g["summary"]
    # the primary evidence is the first finding's own flow; every flow is kept for the issue, the path evidence and the AI
    assert g["evidence"]["flow"] == http["evidence"]["flow"] and g["evidence"]["trace"] == http["evidence"]["trace"]
    assert [(r["code"], r["protocol"]) for r in g["evidence"]["policy_order"]["flows"]] == [("REQ-9", "TCP"), ("REQ-10", "ICMP")]
    assert [(f["protocol"], f["port"]) for f in finding_flows(g["evidence"])] == [("TCP", 9443), ("ICMP", None)]
    key, subject = issue_key(g)
    assert key == "policy_order_block|edge-fw-a|5|6"
    assert [(c, f["protocol"]) for c, f in subject["flows"]] == [("REQ-9", "TCP"), ("REQ-10", "ICMP")]
    # different causes are never merged: another firewall, or another blocking policy
    other, _ = diagnosed(B, code="REQ-11")
    assert len(upgrade_policy_denies([http, icmp, other], {A["node"]: A["text"], B["node"]: B["text"]})) == 2
    assert upgrade_policy_denies([http], {A["node"]: A["text"]})[0]["summary"].startswith("REQ-9: ")   # a single flow keeps the singular wording


# ---------------------------------------------------------------- mutation checks: each missing condition keeps policy_deny
def mutate(text, old, new):
    assert text.count(old) >= 1, old
    return text.replace(old, new)


@pytest.mark.parametrize("name,text,reason", [
    ("later policy disabled", mutate(FW_A, '        set name "WS_TO_APP"\n', '        set name "WS_TO_APP"\n        set status disable\n'),
     "no later policy matches"),
    ("later policy does not cover the port", mutate(FW_A, "set tcp-portrange 9443", "set tcp-portrange 9444"), "no later policy matches"),
    ("later policy is a deny too", mutate(FW_A, "        set action accept\n", "        set action deny\n"), "no later policy matches"),
    ("later policy's source is another host", mutate(FW_A, "set subnet 10.90.10.25 255.255.255.255", "set subnet 10.90.10.26 255.255.255.255"),
     "no later policy matches"),
    ("an unevaluable policy sits between them",
     mutate(FW_A, "    edit 6\n", '    edit 9\n        set srcintf "lan2"\n        set dstintf "uplink1"\n        set srcaddr "all"\n'
                                 '        set dstaddr "all"\n        set users "alice"\n        set action accept\n        set schedule "always"\n'
                                 '        set service "ALL"\n    next\n    edit 6\n'),
     "policy 9, after policy 5, could not be evaluated"),
    ("the later policy itself is unevaluable", mutate(FW_A, 'set service "APP-9443" "PING-REQ"', 'set service "MYSTERY-SVC"'),
     "policy 6, after policy 5, could not be evaluated"),
    ("the static model reads another first match", mutate(FW_A, "    edit 5\n", '    edit 4\n        set srcintf "lan2"\n        set dstintf "uplink1"\n'
                                                                              '        set srcaddr "all"\n        set dstaddr "all"\n        set action deny\n'
                                                                              '        set schedule "always"\n        set service "ALL"\n    next\n    edit 5\n'),
     "static first match is policy 4"),
    ("the static model reads the deciding policy as accept", mutate(FW_A, '        set service "ALL"\n    next\n    edit 6',
                                                                  '        set service "ALL"\n        set action accept\n    next\n    edit 6'),
     "contradicts the traffic analysis"),
], ids=lambda v: v if isinstance(v, str) and len(v) < 60 else None)
def test_each_missing_condition_keeps_the_plain_policy_deny(name, text, reason):
    f, _ = diagnosed(A)
    diag = {}
    [kept] = upgrade_policy_denies([f], {A["node"]: text}, None, diag)
    assert kept is f and kept["type"] == "policy_deny", name
    assert reason in diag["kept_policy_deny"][0]["reason"], (name, diag)


def test_an_unverified_deciding_policy_or_a_foreign_configuration_keeps_policy_deny():
    bf = ScriptedBatfish(None)
    bf.test_filters = lambda *a: [{"Action": "DENY", "Trace": UNNAMED.format(id="5", src=A["src"])}]
    legacy, _ = diagnosed(A, pkt=None, gateway=bf)
    diag = {}
    assert upgrade(legacy, {A["node"]: FW_A}, None, diag) is None and "not verified" in diag["kept_policy_deny"][0]["reason"]
    verified, _ = diagnosed(A)
    diag = {}
    assert upgrade(verified, {}, None, diag) is None and "no configuration" in diag["kept_policy_deny"][0]["reason"]
    diag = {}
    assert upgrade(verified, {A["node"]: "hostname edge-fw-a\ninterface Gi0/1\n!\nend\n"}, None, diag) is None
    assert "FortiGate" in diag["kept_policy_deny"][0]["reason"]
    assert upgrade({"type": "no_policy_permits", "evidence": {}}, {A["node"]: FW_A}) is None   # only policy_deny is considered


def test_a_matching_deny_between_them_is_reported_not_hidden():
    text = mutate(FW_A, "    edit 6\n", '    edit 8\n        set srcintf "lan2"\n        set dstintf "uplink1"\n        set srcaddr "WS-CLIENT"\n'
                                       '        set dstaddr "all"\n        set action deny\n        set schedule "always"\n        set service "ALL"\n    next\n    edit 6\n')
    f, _ = diagnosed(A)
    [g] = upgrade_policy_denies([f], {A["node"]: text})
    assert g["type"] == TYPE and g["evidence"]["policy_order"]["between"] == ["8"]
    assert "The 1 policy between them (8) also matches and denies it." in g["summary"]


def test_later_accepting_policy_reads_configuration_order_not_id_order():
    static = {"effective": "12", "matched": [{"id": "12", "name": "", "action": "deny"}, {"id": "3", "name": "k", "action": "accept"}],
              "verdicts": {"12": True, "3": True}}
    later, between, why = later_accepting_policy(static)
    assert later["id"] == "3" and between == [] and why is None
    assert later_accepting_policy({**static, "verdicts": {"12": True, "7": None, "3": True}})[2] == \
        "policy 7, after policy 12, could not be evaluated statically"


# ================================================================ 3. issue identity and closure
def results_with(code, fw, dispositions, proto="TCP", query_error=None):
    f = {"src": fw["src"], "dst": fw["dst"], "protocol": proto, "port": fw["port"] if proto == "TCP" else None, "start": "client-pc",
         "dispositions": dispositions}
    if query_error:
        f["query_error"] = query_error
    return {code: {"status": "pass" if dispositions == ["ACCEPTED"] else "fail", "kind": "access", "detail": {"flows": [f]}}}


def view(config, results):
    v = view_with(config)
    v.results = results
    return v


REORDERED_A = FW_A.replace(FW_A[FW_A.index("    edit 5\n"):FW_A.index("    edit 6\n")], "") \
    .replace("    next\nend\nconfig router static", "    next\n" + FW_A[FW_A.index("    edit 5\n"):FW_A.index("    edit 6\n")] + "end\nconfig router static")


def test_the_issue_is_keyed_by_firewall_and_both_policies_and_records_the_flow():
    f, _ = diagnosed(A, code="REQ-9")
    [g] = upgrade_policy_denies([f], {A["node"]: FW_A})
    key, subject = issue_key(g)
    assert key == "policy_order_block|edge-fw-a|5|6"
    assert subject["device"] == "edge-fw-a" and subject["policy_id"] == "5" and subject["later"] == "6"
    assert subject["flows"] == [("REQ-9", {"src": A["src"], "dst": A["dst"], "protocol": "TCP", "port": 9443, "start": "client-pc"})]
    assert subject["static_flows"][0]["in_iface"] == "lan2"


def test_closure_needs_the_affected_requirement_re_tested_and_accepted():
    assert "    edit 6\n" in REORDERED_A and REORDERED_A.index("    edit 6\n") < REORDERED_A.index("    edit 5\n")   # the move happened
    f, _ = diagnosed(A, code="REQ-9")
    [g] = upgrade_policy_denies([f], {A["node"]: FW_A})
    _, subject = issue_key(g)
    # the order changed AND the flow is accepted: closed, with both facts in the evidence
    state, evidence = confirm(TYPE, subject, view(REORDERED_A, results_with("REQ-9", A, ["ACCEPTED"])))
    assert state == "closed"
    assert evidence[0] == "EDGE-FW-A: policy 6 is now the first policy matching 10.90.10.25 → 10.90.20.40 TCP/9443 (static re-evaluation)."
    assert "REQ-9: 10.90.10.25 → 10.90.20.40 TCP/9443 is now accepted" in evidence[1]
    # the order changed but another fault still blocks the traffic: NOT closed, and the evidence says both things
    state, evidence = confirm(TYPE, subject, view(REORDERED_A, results_with("REQ-9", A, ["DENIED_OUT"])))
    assert state == "not_confirmed"
    assert "policy 6 is now the first policy" in evidence[0] and "is still not accepted (DENIED_OUT)" in evidence[1]
    # the order did not change: not confirmed, and the note says policy 5 is still first
    state, evidence = confirm(TYPE, subject, view(FW_A, results_with("REQ-9", A, ["DENIED_OUT"])))
    assert state == "not_confirmed" and "policy 5 is still the first policy" in evidence[0]
    # unknown results never count as resolved: untested, errored, or an unreadable configuration with an accepted flow
    assert confirm(TYPE, subject, view(REORDERED_A, {}))[0] == "not_confirmed"
    state, evidence = confirm(TYPE, subject, view(REORDERED_A, results_with("REQ-9", A, ["ACCEPTED"], query_error="engine timeout")))
    assert state == "not_confirmed" and "was not tested" in evidence[-1]
    state, evidence = confirm(TYPE, subject, view(None, results_with("REQ-9", A, ["ACCEPTED"])))
    assert state == "closed" and "could not be re-read" in evidence[0]       # the flow test decides; the note only reports


def test_one_issue_for_http_and_icmp_closes_only_when_both_flows_are_accepted():
    http, _ = diagnosed(A, code="REQ-9")
    icmp, _ = diagnosed(A, proto="ICMP", code="REQ-10")
    findings = upgrade_policy_denies([http, icmp], {A["node"]: FW_A})
    assert len(findings) == 1                                        # merged: one finding, whose issue records BOTH flows
    for i, f in enumerate(findings):
        f["id"] = i + 1
    v1 = view(FW_A, {})
    v1.findings = findings
    half = {**results_with("REQ-9", A, ["ACCEPTED"]), **results_with("REQ-10", A, ["DENIED_OUT"], proto="ICMP")}
    v2 = view(REORDERED_A, half)
    v2.number = 2
    [issue] = evaluate_chain([v1, v2])
    assert issue["type"] == TYPE and issue["status"] == "not_confirmed" and issue["requirement_codes"] == ["REQ-10", "REQ-9"]
    assert any("REQ-10" in e and "still not accepted" in e for e in issue["evidence"])
    both = {**half, **results_with("REQ-10", A, ["ACCEPTED"], proto="ICMP")}
    v3 = view(REORDERED_A, both)
    v3.number = 3
    [issue] = evaluate_chain([v1, v2, v3])
    assert issue["status"] == "closed" and issue["closed_in"]["version"] == 3
    # row grouping: the issue is about the blocking policy, so it joins that policy's row with a plain policy_deny on it
    rows = group_rows([{"key": issue["key"], "type": TYPE, "status": "open", "policy": {"device": "edge-fw-a", "policy_id": "5"}, "title": "t"},
                       {"key": "policy_deny|edge-fw-a|5", "type": "policy_deny", "status": "open", "policy": {"device": "edge-fw-a", "policy_id": "5"}, "title": "u"}])
    assert len(rows) == 1 and rows[0]["kind"] == "policy" and rows[0]["policy_id"] == "5"


# ================================================================ 4. AI explanation facts and safeguards
def test_facts_state_the_unreached_allow_policy_and_the_candidate_only(db_factory):
    from app.models import Finding
    f, _ = diagnosed(A, code="REQ-9")
    [g] = upgrade_policy_denies([f], {A["node"]: FW_A})
    with db_factory() as db:
        facts = build_facts(db, Finding(type=g["type"], title=g["title"], summary=g["summary"], evidence=g["evidence"], asset_id=None))
    text = "\n".join(facts.lines)
    assert facts.outcome == "blocked" and facts.finding_type == ORDER_BLOCK and facts.later_policy == {"id": "6", "name": "WS_TO_APP"}
    assert "DECIDING POLICY: 5, action DENY" in text
    assert "ALLOW POLICY EXISTS BUT IS NOT REACHED: policy 6 (WS_TO_APP) on edge-fw-a matches this flow with action accept, but policy 5 comes before it" in text
    assert "No new rule is needed for this flow." in text and "POLICIES BETWEEN THEM: none" in text
    assert "CANDIDATE REPAIR (NOT VERIFIED): move policy 6 above policy 5 on edge-fw-a" in text
    assert facts.must_mention == ["policy 5", "policy 6"]


FACTS = Facts(lines=["TESTED FLOW: 10.90.10.25 -> 10.90.20.40 TCP/9443"], outcome="blocked", codes=["REQ-9"],
              must_mention=["policy 5", "policy 6"], policy_name=None, finding_type=ORDER_BLOCK, later_policy={"id": "6", "name": "WS_TO_APP"})
GOOD = ("**WHAT HAPPENED:** REQ-9 traffic from 10.90.10.25 to 10.90.20.40 on TCP/9443 is denied at EDGE-FW-A by policy 5, which comes "
        "first; policy 6 (WS_TO_APP) would accept the same traffic but is never reached.\n"
        "**SUGGESTED NEXT STEP:** Test moving policy 6 above policy 5 in the simulation as a candidate, then compare every requirement "
        "before and after; do not treat it as a fix until that comparison is done.")


def test_the_checker_accepts_the_honest_explanation_and_rejects_new_rule_advice_and_certainty():
    assert check_explanation(GOOD, FACTS) == []
    bad_rule = GOOD.replace("Test moving policy 6 above policy 5", "Create a new rule that permits this traffic, or move policy 6 above policy 5")
    problems = check_explanation(bad_rule, FACTS)
    assert any("advises 'Create a new rule'" in p and "move it, not to add a rule" in p for p in problems)
    for phrase in ("Add a policy allowing TCP/9443", "configure an explicit policy for it", "add an accept rule"):
        assert any("advises" in p for p in check_explanation(GOOD.replace("Test moving", phrase + ", then test moving"), FACTS)), phrase
    certain = GOOD.replace("as a candidate", "which will restore access")
    assert any("presents the move as a proven fix" in p for p in check_explanation(certain, FACTS))
    assert any("proven fix" in p for p in check_explanation(GOOD.replace("as a candidate", "; this fixes the problem"), FACTS))
    assert any("proven fix" in p for p in check_explanation(GOOD.replace("as a candidate", "; the move is safe to apply"), FACTS))
    # allow-wording about the flow's OUTCOME is still rejected; only wording about policy 6 is accepted
    outcome = GOOD.replace("is denied at EDGE-FW-A by policy 5", "is allowed at EDGE-FW-A despite policy 5")
    assert any("allow wording" in p for p in check_explanation(outcome, FACTS))
    silent = GOOD.replace("policy 6 (WS_TO_APP) would accept the same traffic but is never reached", "another policy exists lower down") \
        .replace("Test moving policy 6 above policy 5", "Test reordering the policies")
    assert any("does not name policy 6" in p for p in check_explanation(silent, FACTS))
    # a plain blocked finding (no later policy) keeps the strict allow-word rule
    plain = Facts(lines=[], outcome="blocked", codes=["REQ-9"], must_mention=["policy 5"], finding_type="policy_deny")
    assert any("allow wording" in p for p in check_explanation(GOOD.replace("would accept", "would allow"), plain))


# ================================================================ 5. end to end: an analysis run stores the finding and the issue
FW_PKG = (('config system global\n    set hostname "edge-fw-a"\nend\n' + FW_A)
          .replace("10.90.10.25", "10.0.10.10").replace("10.90.20.40", "10.0.10.20").replace("set tcp-portrange 9443", "set tcp-portrange 443")
          .replace("10.90.10.1 255.255.255.0", "10.0.10.1 255.255.255.0").replace("10.90.20.0", "10.0.20.0"))


class OrderBlockedEngine:
    """The package's REQ-01 (TCP/443) is denied at the FortiGate by the unnamed policy 5; the exact lookup says so."""

    def __init__(self, base):
        self.base = base

    def __getattr__(self, name):
        return getattr(self.base, name)

    def reachability(self, src, dst, start, protocol, port):
        fw = {**A, "node": "edge-fw-a", "src": src, "dst": dst, "port": port}
        return [denied_trace(fw, protocol, packet(fw, protocol))]

    def test_filter_packet(self, node, filter_name, start, pkt):
        return [{"Action": "DENY", "Line_Content": "line:11", "Trace": UNNAMED.format(id="5", src=pkt["srcIp"]), "Filter_Name": filter_name}]

    def test_filters(self, *args):
        return [{"Action": "PERMIT", "Trace": "Matched policy named WRONG: 999"}]


def test_a_run_stores_the_order_finding_and_the_issue_opens_against_both_policies(client, make_user, fake):
    from tests.package_factory import package_files
    fake["bf"] = OrderBlockedEngine(fake["bf"])
    files = package_files()
    files["package/assets.json"]["assets"].append(
        {"id": "edge-fw-a", "display_name": "EDGE-FW-A", "batfish_node": "edge-fw-a", "config_file": "network/configs/edge-fw-a.cfg",
         "interfaces": ["lan2", "uplink1"], "zone": "Perimeter"})
    files["package/network/configs/edge-fw-a.cfg"] = FW_PKG
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "done", run
    findings = client.get(f"/runs/{run_id}/findings").json()
    [f] = [x for x in findings if x["type"] in (TYPE, "policy_deny", "no_policy_permits")]
    assert f["type"] == TYPE and f["title"] == "Required access blocked by policy order"
    assert "REQ-01" in f["summary"] and "Candidate repair: test moving policy 6 above policy 5" in f["summary"]
    detail = client.get(f"/findings/{f['id']}").json()
    order = detail["evidence"]["policy_order"]
    assert (order["effective_policy"], order["later_policy"], order["later_name"]) == ("5", "6", "WS_TO_APP")
    assert detail["evidence"]["policy"]["policy_id"] == "5" and detail["evidence"]["policy"]["lookup"]["status"] == LOOKUP_VERIFIED
    assert detail["evidence"]["candidate_repair"]["operation"] == "move_policy"
    assert run["static_checks"]["policy_order_block"] == {"kept_policy_deny": []}
    issues = client.get(f"/snapshots/{snapshot['id']}/issues").json()["issues"]
    [issue] = [i for i in issues if i["type"] == TYPE]
    assert issue["key"] == "policy_order_block|edge-fw-a|5|6" and issue["status"] == "open"
    assert issue["policy"] == {"device": "edge-fw-a", "policy_id": "5"} and issue["requirement_codes"] == ["REQ-01"]
