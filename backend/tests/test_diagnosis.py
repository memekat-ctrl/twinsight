"""Findings say only what the evidence shows."""
from app.services.diagnosis import diagnose
from tests.fakes import ScriptedBatfish, firewall_trace


def result(status, flows):
    return {"status": status, "flows": flows}


def flow(trace, src="10.10.30.10", dst="10.10.40.10", port=1433):
    return {"src": src, "dst": dst, "src_label": "APP-S", "dst_label": "DB-S", "start": "app-s",
            "protocol": "TCP", "port": port, "dispositions": [trace["disposition"]], "traces": [trace]}


def test_named_deny_policy_becomes_policy_deny():
    bf = ScriptedBatfish(None, {("i-fw", "10.10.30.10", "10.10.40.10"): ("DENY", "40", "allow-app-db")})
    [f] = diagnose(bf, {"REQ-05": result("fail", [flow(firewall_trace("DENIED_OUT"))])}, {"REQ-05": "allow"})
    assert f["type"] == "policy_deny" and f["grouping_key"] == "i-fw:policy:40"
    assert "blocked at I-FW by policy 40 (allow-app-db)" in f["summary"]
    assert bf.filter_calls == [("i-fw", "@out(vlan40)", "@enter(i-fw[vlan30])")]  # same query as run_s2_check.py


def test_implicit_deny_on_default_route_points_at_the_route_not_a_policy():
    trace = firewall_trace("DENIED_OUT", node="p-fw", in_if="port3", out_if="port1",
                           routes=["static (Network: 0.0.0.0/0, Next Hop: ip 10.0.0.1)"])
    [f] = diagnose(ScriptedBatfish(None), {"REQ-04": result("fail", [flow(trace, port=8443)])}, {"REQ-04": "allow"})
    assert f["type"] == "no_policy_permits"
    assert "default route 0.0.0.0/0" in f["summary"] and "policy 4" not in f["summary"]


def test_other_failures_report_the_symptom_only():
    trace = {"disposition": "NEIGHBOR_UNREACHABLE",
             "hops": [{"node": "i-fw", "steps": [{"action": "TRANSMITTED", "input_interface": None,
                                                   "output_interface": "vlan40", "filter": None,
                                                   "filter_type": None, "routes": []}]}], "text": ""}
    [f] = diagnose(ScriptedBatfish(None), {"REQ-05": result("fail", [flow(trace)])}, {"REQ-05": "allow"})
    assert f["type"] == "connectivity_failure"
    assert "NEIGHBOR_UNREACHABLE at I-FW (vlan40)" in f["summary"] and "not diagnosed yet" in f["summary"]


def test_violations_through_the_same_policy_are_grouped():
    allow_all = ("ACCEPT", "5", "allow-all")
    bf = ScriptedBatfish(None, {("i-fw", "10.10.20.10", "10.10.30.10"): allow_all,
                                ("i-fw", "10.10.20.10", "10.10.40.10"): allow_all})
    ok = firewall_trace("ACCEPTED", action="PERMITTED")
    results = {"REQ-07": result("fail", [flow(ok, src="10.10.20.10", dst="10.10.30.10", port=22)]),
               "REQ-08": result("fail", [flow(ok, src="10.10.20.10", dst="10.10.40.10", port=1433)])}
    [f] = diagnose(bf, results, {"REQ-07": "deny", "REQ-08": "deny"})
    assert f["type"] == "excess_access" and f["grouping_key"] == "i-fw:policy:5"
    assert f["evidence"]["requirement_codes"] == ["REQ-07", "REQ-08"]
    assert f["summary"].startswith("Policy 5 (allow-all) on I-FW lets through traffic that 2 requirements forbid")


def test_violations_without_identified_policy_stay_separate():
    ok = firewall_trace("ACCEPTED", action="PERMITTED")
    results = {"REQ-07": result("fail", [flow(ok, port=22)]), "REQ-14": result("fail", [flow(ok, port=22)])}
    findings = diagnose(ScriptedBatfish(None), results, {"REQ-07": "deny", "REQ-14": "deny"})
    assert len(findings) == 2 and all(f["grouping_key"] is None for f in findings)


def test_passing_requirements_create_no_findings():
    assert diagnose(ScriptedBatfish(None), {"REQ-01": {"status": "pass", "flows": []}}, {"REQ-01": "allow"}) == []
