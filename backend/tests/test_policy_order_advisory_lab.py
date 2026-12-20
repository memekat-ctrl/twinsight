"""Physical-lab shapes (synthetic, from tests/test_physical_lab_repair.export_text) for the policy-order advisory.

Review of 2 Dec: in the Clean scenario FW1 allows the required HTTP and PING flows with policy 2 before its catch-all
deny policy 1, and TwinSight raised "policy 1 could deny … if policy 2 changes". That is the ordinary rule order; the
advisory is now suppressed for a later CATCH-ALL deny only. The three cases asked for:
1. Clean — FW1 allows the flows, no advisory;
2. Policy Order — an earlier deny that really blocks the flows stays an access-blocking diagnosis (that is a different
   code path: diagnosis.policy_deny from the analysis's own denied trace), and no advisory is raised either;
3. Combined — FW1 permits locally and raises no advisory; FW2 blocks both flows and that stays a real failure.
"""
from __future__ import annotations

from app.services.masked import evaluate_policy_order, policy_order_concerns
from tests.test_physical_lab_repair import export_text

FW1_CLEAN = export_text("TS-FW1", "10.77.10.1", "10.77.255.1", policy_first="2")
FW1_FAULT = export_text("TS-FW1", "10.77.10.1", "10.77.255.1", policy_first="1")
FW2_CLEAN = export_text("TS-FW2", "10.77.20.1", "10.77.255.2", "2", lab_policy_direction=("wan1", "internal1"))
# Combined: FW2's lab policy 2 has NO action line (deny by documented default), exactly like TS-FW2_policy2_deny.conf
FW2_DENY = FW2_CLEAN.replace('        set action accept\n        set schedule "always"\n        set service "LAB_WEB_8000" "PING"',
                             '        set schedule "always"\n        set service "LAB_WEB_8000" "PING"')
assert FW2_DENY != FW2_CLEAN

HTTP = {"src": "10.77.10.10", "dst": "10.77.20.10", "protocol": "tcp", "port": 8000, "start": "lab-client"}
PING = {"src": "10.77.10.10", "dst": "10.77.20.10", "protocol": "icmp", "port": None, "start": "lab-client", "icmp_type": 8}


def hop(node, in_if, out_if):
    return {"node": node, "steps": [{"action": "RECEIVED", "input_interface": in_if, "output_interface": None},
                                    {"action": "FORWARDED", "input_interface": None, "output_interface": out_if}]}


def results(*hops):
    return {"LAB-HTTP-01": {"flows": [{**HTTP, "traces": [{"hops": list(hops)}]}]},
            "LAB-PING-01": {"flows": [{**PING, "traces": [{"hops": list(hops)}]}]}}


EXPECT = {"LAB-HTTP-01": "allow", "LAB-PING-01": "allow"}
BOTH = (hop("ts-fw1", "internal1", "wan1"), hop("ts-fw2", "wan1", "internal1"))


def test_clean_fw1_allows_the_required_flows_and_raises_no_hypothetical_advisory():
    for flow in (HTTP, PING):
        ev = evaluate_policy_order(FW1_CLEAN, flow, "internal1", "wan1", "allow", decided_policy="2", cross_checked=True)
        assert ev["state"] == "determined" and (ev["effective"], ev["effective_action"]) == ("2", "accept")
        assert [m["id"] for m in ev["matched"]] == ["2", "1"] and ev["later"] == [] and ev["catch_all_denies"] == ["1"]
    diag = {}
    concerns = policy_order_concerns({"ts-fw1": FW1_CLEAN, "ts-fw2": FW2_CLEAN}, results(*BOTH), EXPECT,
                                     lambda flow, trace, node: "2", lambda f: "client → server", diag)
    assert concerns == [] and diag["evaluated"] == 4 and diag["not_determined"] == []


def test_policy_order_fault_keeps_the_access_blocking_diagnosis_and_raises_no_advisory():
    for flow in (HTTP, PING):
        ev = evaluate_policy_order(FW1_FAULT, flow, "internal1", "wan1", "allow", decided_policy="1", cross_checked=True)
        assert (ev["effective"], ev["effective_action"]) == ("1", "deny")        # the real block: what diagnosis.policy_deny reports
        assert ev["later"] == [] and ev["catch_all_denies"] == []                # a later ACCEPT is no contradiction for "allow"
    assert policy_order_concerns({"ts-fw1": FW1_FAULT, "ts-fw2": FW2_CLEAN}, results(*BOTH), EXPECT,
                                 lambda flow, trace, node: "1" if node == "ts-fw1" else "2", lambda f: "x") == []


def test_combined_fw1_permits_locally_without_advisory_while_fw2_really_blocks():
    ev1 = evaluate_policy_order(FW1_CLEAN, HTTP, "internal1", "wan1", "allow", decided_policy="2", cross_checked=True)
    assert (ev1["effective"], ev1["effective_action"], ev1["later"], ev1["catch_all_denies"]) == ("2", "accept", [], ["1"])
    for flow in (HTTP, PING):
        ev2 = evaluate_policy_order(FW2_DENY, flow, "wan1", "internal1", "allow", decided_policy="2", cross_checked=True)
        assert (ev2["effective"], ev2["effective_action"]) == ("2", "deny")      # no action line: deny — the real FW2 failure
        assert ev2["later"] == [] and ev2["matched"][0]["catch_all"] is False     # a SPECIFIC deny is never a catch-all
    # the flows are denied at FW2, so FW2 is the last hop the analysis records; FW1 still raises nothing
    assert policy_order_concerns({"ts-fw1": FW1_CLEAN, "ts-fw2": FW2_DENY}, results(*BOTH), EXPECT,
                                 lambda flow, trace, node: "2", lambda f: "x") == []
