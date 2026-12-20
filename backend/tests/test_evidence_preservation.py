"""Evidence preservation 1: trace steps keep the packet at each filter, translations, sessions and translated packets
(BESIDE every original field), and the deciding rule is looked up with the trace's own device, filter, entry interface
and packet. A lookup that contradicts its step, returns nothing or fails names no rule and never changes the traffic
outcome; the original-packet lookup is kept only as an explicitly marked legacy fallback.

Traces are built from real pybatfish datamodel objects and converted by the application's own trace_to_dict.
Device, filter, interface and policy names are invented here (and renamed between tests); the application code
never sees them except through these traces."""
import attr
import pytest
from pybatfish.datamodel import flow as F
from sqlalchemy import select

from app.models import RequirementResult
from app.services.batfish_gateway import (BatfishQueryError, PacketIncomplete, packet_headers, quoted_filter,
                                          trace_to_dict)
from app.services.diagnosis import _decision_hop, diagnose, lookup_policy
from app.services.flow_evidence import policy_refs_of
from app.services.issues import issue_key
from tests.fakes import firewall_trace
from tests.test_ai import FakeLLM
from tests.test_ai_path import EXPLAIN_OK, ask, llm  # noqa: F401
from tests.test_analysis_api import FakeBatfish, fake, sign_in_and_upload  # noqa: F401
from tests.test_topology_api import PATH

ORIGINAL_KEYS = {"action", "input_interface", "output_interface", "filter", "filter_type", "routes", "next_hop"}
NEW_KEYS = {"step_type", "packet", "transformation", "session", "transformed_packet"}


# ------------------------------------------------------------------------------------------------ trace builders
def pkt(src, dst, sport=49152, dport=443, proto="TCP", syn=1, ack=0, icmp_type=0, icmp_code=0, node="client"):
    values = {a.name: 0 for a in attr.fields(F.Flow)}
    values.update(srcIp=src, dstIp=dst, srcPort=sport, dstPort=dport, ipProtocol=proto, ingressNode=node,
                  ingressVrf="default", ingressInterface=None, tcpFlagsSyn=syn, tcpFlagsAck=ack,
                  icmpVar=icmp_type, icmpCode=icmp_code, packetLength=512)
    return F.Flow(**values)


def fw_trace(node, in_if, out_if, filt, ftype, action, at_filter, nat_to=None, disposition=None, session=True):
    """client -> firewall [translation] filter [session] exit -> server (when permitted)."""
    steps = [F.Step(F.EnterInputIfaceStepDetail(in_if, "default"), "RECEIVED")]
    if nat_to:
        steps.append(F.Step(F.TransformationStepDetail("DEST_NAT", [F.FlowDiff("dstIp", nat_to[0], nat_to[1])]),
                            "TRANSFORMED"))
    steps.append(F.Step(F.RoutingStepDetail([], None, None, out_if), "FORWARDED"))
    steps.append(F.Step(F.FilterStepDetail(filt, ftype, in_if, at_filter), action))
    if action == "PERMITTED":
        if session:
            steps.append(F.Step(F.SetupSessionStepDetail("IncomingSessionScope", "Accept", {}, None), "SETUP_SESSION"))
        steps.append(F.Step(F.ExitOutputIfaceStepDetail(out_if, None), "TRANSMITTED"))
    hops = [F.Hop("client", [F.Step(F.OriginateStepDetail("default"), "ORIGINATED")]), F.Hop(node, steps)]
    if action == "PERMITTED":
        hops.append(F.Hop("server", [F.Step(F.EnterInputIfaceStepDetail("eth0", "default"), "RECEIVED")]))
    return trace_to_dict(F.Trace(disposition or ("ACCEPTED" if action == "PERMITTED" else "DENIED_OUT"), hops))


class ExactGateway:
    """Answers the exact lookup from a table keyed by (node, filter, src, dst, dst port); the legacy lookup on purpose
    gives a DIFFERENT answer, so a test notices if the legacy path was used where the exact one should be."""

    def __init__(self, table=None, fail=None, legacy=None):
        self.table, self.fail = table or {}, fail
        self.legacy = legacy if legacy is not None else [{"Action": "PERMIT", "Trace": "Matched policy named WRONG: 999"}]
        self.exact_calls, self.legacy_calls = [], []

    def test_filter_packet(self, node, filter_name, start, packet):
        self.exact_calls.append((node, filter_name, start, dict(packet)))
        packet_headers(packet)                                  # the real header builder: refuses incomplete packets
        if self.fail:
            raise self.fail
        return list(self.table.get((node, filter_name, packet["srcIp"], packet["dstIp"], packet["dstPort"]), []))

    def test_filters(self, node, filters, start, src, dst, protocol, port):
        self.legacy_calls.append((node, filters, start))
        return list(self.legacy)


FLOW = {"src": "198.18.7.10", "dst": "198.18.0.80", "protocol": "TCP", "port": 443}


# ------------------------------------------------------------------------------------------------ trace_to_dict
def test_trace_keeps_every_original_field_and_adds_the_engine_evidence_beside_it():
    at_filter = pkt("198.18.7.10", "172.16.5.5")
    steps = [F.Step(F.EnterInputIfaceStepDetail("wan0", "default"), "RECEIVED"),
             F.Step(F.TransformationStepDetail("DEST_NAT", [F.FlowDiff("dstIp", "198.18.0.80", "172.16.5.5")]), "TRANSFORMED"),
             F.Step(F.RoutingStepDetail([], None, None, "lan3"), "FORWARDED"),
             F.Step(F.FilterStepDetail("WAN-IN", "POST_TRANSFORMATION_INGRESS_FILTER", "wan0", at_filter), "PERMITTED"),
             F.Step(F.SetupSessionStepDetail("IncomingSessionScope", "Accept", {}, None), "SETUP_SESSION"),
             F.Step(F.ExitOutputIfaceStepDetail("lan3", pkt("198.18.7.10", "172.16.5.5")), "TRANSMITTED"),
             F.Step(F.ArpErrorStepDetail("lan3", "172.16.5.1"), "NEIGHBOR_UNREACHABLE")]
    out = trace_to_dict(F.Trace("NEIGHBOR_UNREACHABLE", [F.Hop("edge-fw-9", steps)]))
    got = out["hops"][0]["steps"]
    for s in got:
        assert set(s) == ORIGINAL_KEYS | NEW_KEYS
    assert [s["action"] for s in got] == ["RECEIVED", "TRANSFORMED", "FORWARDED", "PERMITTED", "SETUP_SESSION",
                                         "TRANSMITTED", "NEIGHBOR_UNREACHABLE"]
    assert got[0]["input_interface"] == "wan0" and got[2]["output_interface"] == "lan3"
    assert got[3]["filter"] == "WAN-IN" and got[3]["filter_type"] == "POST_TRANSFORMATION_INGRESS_FILTER"
    assert got[6]["next_hop"] == "172.16.5.1" and got[6]["output_interface"] == "lan3"   # diagnosis v3 field intact
    assert out["disposition"] == "NEIGHBOR_UNREACHABLE" and out["text"]
    packet = got[3]["packet"]
    assert (packet["srcIp"], packet["dstIp"], packet["srcPort"], packet["dstPort"], packet["ipProtocol"]) == \
        ("198.18.7.10", "172.16.5.5", 49152, 443, "TCP")
    assert packet["tcpFlagsSyn"] == 1 and packet["tcpFlagsAck"] == 0 and packet["packetLength"] == 512
    assert {f"tcpFlags{n}" for n in ("Ack", "Cwr", "Ece", "Fin", "Psh", "Rst", "Syn", "Urg")} <= set(packet)
    assert got[1]["transformation"] == {"type": "DEST_NAT",
                                        "diffs": [{"field": "dstIp", "old": "198.18.0.80", "new": "172.16.5.5"}]}
    assert got[4]["session"]["kind"] == "setup" and got[4]["step_type"] == "SetupSessionStepDetail"
    assert got[5]["transformed_packet"]["dstIp"] == "172.16.5.5"
    assert got[0]["packet"] is None and got[0]["transformation"] is None   # absent where the engine has none


def test_icmp_packet_keeps_type_and_code():
    trace = fw_trace("core-gw-2", "ge-0/0/1", "ge-0/0/7", "ACL-IN", "INGRESS_FILTER", "DENIED",
                     pkt("10.20.1.5", "10.30.2.6", None, None, "ICMP", 0, 0, icmp_type=8, icmp_code=0))
    packet = next(s["packet"] for s in trace["hops"][1]["steps"] if s["packet"])
    assert packet["ipProtocol"] == "ICMP" and packet["icmpVar"] == 8 and packet["icmpCode"] == 0


# ------------------------------------------------------------------------------------------------ pinned headers
def test_headers_pin_every_field_the_filter_can_match():
    tcp = trace_to_dict(F.Trace("x", [F.Hop("n", [F.Step(F.FilterStepDetail("f", "INGRESS_FILTER", "i",
                                                                          pkt("1.1.1.1", "2.2.2.2", 40000, 22, syn=0, ack=1)), "DENIED")])]))
    h = packet_headers(tcp["hops"][0]["steps"][0]["packet"])
    assert (h.srcIps, h.dstIps, h.srcPorts, h.dstPorts, h.ipProtocols) == ("1.1.1.1", "2.2.2.2", "40000", "22", ["TCP"])
    [match] = h.tcpFlags
    assert match.tcpFlags.ack is True and match.tcpFlags.syn is False
    assert all(getattr(match, f"use{n}") for n in ("Ack", "Cwr", "Ece", "Fin", "Psh", "Rst", "Syn", "Urg"))
    assert h.packetLengths == "512" and str(h.dscps) in ("0", "[0]") and str(h.ecns) in ("0", "[0]")
    assert h.fragmentOffsets == "0"                                       # pybatfish normalises lists to text
    icmp = packet_headers({"srcIp": "1.1.1.1", "dstIp": "2.2.2.2", "ipProtocol": "ICMP", "icmpVar": 3, "icmpCode": 1})
    assert str(icmp.icmpTypes) == "3" and str(icmp.icmpCodes) == "1" and icmp.srcPorts is None and icmp.tcpFlags is None


@pytest.mark.parametrize("packet, missing", [
    ({"srcIp": "1.1.1.1", "dstIp": "2.2.2.2"}, "ipProtocol"),
    ({"srcIp": "1.1.1.1", "dstIp": "2.2.2.2", "ipProtocol": "UDP", "dstPort": 53}, "port"),
    ({"srcIp": "1.1.1.1", "dstIp": "2.2.2.2", "ipProtocol": "TCP", "srcPort": 1, "dstPort": 2}, "TCP flag"),
    ({"srcIp": "1.1.1.1", "dstIp": "2.2.2.2", "ipProtocol": "ICMP", "icmpVar": 8}, "type or code"),
])
def test_incomplete_packets_are_refused_not_guessed(packet, missing):
    with pytest.raises(PacketIncomplete, match=missing):
        packet_headers(packet)


def test_a_filter_name_that_cannot_be_named_exactly_is_refused():
    assert quoted_filter("~COMBINED_OUTGOING_ACL~inside~") == '"~COMBINED_OUTGOING_ACL~inside~"'
    with pytest.raises(PacketIncomplete):
        quoted_filter('bad"name')


# ------------------------------------------------------------------------------------------------ lookup_policy
def nat_point():
    """Renamed ASA-shaped firewall: destination translated BEFORE the filter; the filter saw the real address."""
    trace = fw_trace("edge-fw-9", "wan0", "lan3", "WAN-IN", "POST_TRANSFORMATION_INGRESS_FILTER", "PERMITTED",
                     pkt("198.18.7.10", "172.16.5.5"), nat_to=("198.18.0.80", "172.16.5.5"))
    return _decision_hop(trace, {"PERMITTED"})


def test_nat_aware_lookup_uses_the_exact_filter_entry_and_packet_recorded_at_the_filter():
    point = nat_point()
    gw = ExactGateway({("edge-fw-9", "WAN-IN", "198.18.7.10", "172.16.5.5", 443):
                       [{"Filter_Name": "WAN-IN", "Action": "PERMIT",
                         "Line_Content": "permit tcp host 198.18.7.10 host 172.16.5.5 eq 443", "Trace": "matched line 1"}]})
    result = lookup_policy(gw, point, FLOW)
    [(node, filt, start, packet)] = gw.exact_calls
    assert (node, filt, start) == ("edge-fw-9", "WAN-IN", "@enter(edge-fw-9[wan0])")
    assert packet["dstIp"] == "172.16.5.5" and packet["tcpFlagsSyn"] == 1      # not the original 198.18.0.80
    assert gw.legacy_calls == []
    lk = result["lookup"]
    assert (lk["method"], lk["status"], lk["trace_action"]) == ("trace_filter_packet", "verified", "PERMITTED")
    assert lk["line"].startswith("permit tcp") and lk["filter_type"] == "POST_TRANSFORMATION_INGRESS_FILTER"
    assert result["action"] == "PERMIT" and result["policy_id"] is None         # no id is invented for an ACL line


def test_fortios_policy_text_gives_the_same_policy_through_the_exact_and_the_legacy_lookup():
    trace = fw_trace("perimeter-3", "dmz1", "inside4", "interface~inside4~OUTGOING_FILTER", "EGRESS_FILTER", "DENIED",
                     pkt("10.66.1.4", "10.77.2.9", 51000, 8443))
    point = _decision_hop(trace, {"DENIED"})
    rows = [{"Filter_Name": "interface~inside4~OUTGOING_FILTER", "Action": "DENY", "Line_Content": "line:2",
             "Trace": "- Matched policy named drop-dmz-app: 412\n  - Matched source address"}]
    flow = {"src": "10.66.1.4", "dst": "10.77.2.9", "protocol": "TCP", "port": 8443}
    exact = lookup_policy(ExactGateway({("perimeter-3", rows[0]["Filter_Name"], "10.66.1.4", "10.77.2.9", 8443): rows}),
                          point, flow)
    legacy_point = {k: v for k, v in point.items() if k != "packet"}
    legacy_gw = ExactGateway(legacy=rows)
    legacy = lookup_policy(legacy_gw, legacy_point, flow)
    assert legacy_gw.legacy_calls == [("perimeter-3", "@out(inside4)", "@enter(perimeter-3[dmz1])")]   # exit interface
    for key in ("policy_id", "policy_name", "action"):
        assert exact[key] == legacy[key]
    assert (exact["policy_id"], exact["policy_name"]) == ("412", "drop-dmz-app")
    assert exact["lookup"]["status"] == "verified" and legacy["lookup"]["status"] == "legacy"
    assert legacy["lookup"]["method"] == "legacy_interface_original_packet"


@pytest.mark.parametrize("answer, why", [("DENY", "answered DENY"), ("MAYBE", "not recognised")])
def test_a_lookup_that_does_not_agree_with_its_step_names_nothing(answer, why):
    point = nat_point()
    rows = [{"Filter_Name": "WAN-IN", "Action": answer, "Line_Content": "x", "Trace": "Matched policy named p: 5"}]
    result = lookup_policy(ExactGateway({("edge-fw-9", "WAN-IN", "198.18.7.10", "172.16.5.5", 443): rows}), point, FLOW)
    assert (result["policy_id"], result["policy_name"], result["action"]) == (None, None, None)
    assert result["lookup"]["status"] == "mismatch" and why in result["lookup"]["reason"]
    assert result["evidence"] == rows                                           # the contradicting answer is kept


@pytest.mark.parametrize("gw, status", [
    (ExactGateway(fail=BatfishQueryError("testFilters", "engine said no")), "query_failed"),
    (ExactGateway(fail=RuntimeError("connection reset")), "query_failed"),
    (ExactGateway({}), "no_rows"),
    (ExactGateway({("edge-fw-9", "WAN-IN", "198.18.7.10", "172.16.5.5", 443):
                   [{"Filter_Name": "OTHER-FILTER", "Action": "PERMIT"}]}), "no_rows"),
])
def test_unavailable_lookups_are_recorded_as_uncertainty_and_never_raise(gw, status):
    result = lookup_policy(gw, nat_point(), FLOW)
    assert result["policy_id"] is None and result["action"] is None and result["lookup"]["status"] == status
    assert gw.legacy_calls == []                                                # no silent fall back to the old path


def test_an_incomplete_recorded_packet_is_not_completed_by_guessing():
    point = nat_point()
    point["packet"] = {k: v for k, v in point["packet"].items() if not k.startswith("tcpFlags")}
    result = lookup_policy(ExactGateway(), point, FLOW)
    assert result["lookup"]["status"] == "packet_incomplete" and result["policy_id"] is None


def test_a_trace_without_a_recorded_packet_uses_the_legacy_lookup_and_says_so():
    trace = firewall_trace("DENIED_OUT", node="fw-old", in_if="port1", out_if="port2")    # stored-trace shape
    point = _decision_hop(trace, {"DENIED"})
    gw = ExactGateway(legacy=[{"Action": "DENY", "Trace": "Matched policy named block: 7"}])
    result = lookup_policy(gw, point, {"src": "10.0.0.1", "dst": "10.0.0.2", "protocol": "TCP", "port": 80})
    assert gw.exact_calls == [] and gw.legacy_calls == [("fw-old", "@out(port2)", "@enter(fw-old[port1])")]
    assert result["policy_id"] == "7" and result["lookup"]["status"] == "legacy"
    assert result["lookup"]["method"] == "legacy_interface_original_packet" and "no packet" in result["lookup"]["reason"]


def test_a_gateway_without_the_exact_lookup_is_legacy_never_verified():
    class OldGateway:
        def test_filters(self, *args):
            return [{"Action": "PERMIT", "Trace": "Matched policy named allow: 3"}]
    result = lookup_policy(OldGateway(), nat_point(), FLOW)
    assert result["lookup"]["status"] == "legacy" and "not available" in result["lookup"]["reason"]
    assert result["lookup"]["packet_checked"] == {"src": FLOW["src"], "dst": FLOW["dst"], "protocol": "TCP", "port": 443}


def test_a_legacy_lookup_error_is_recorded_instead_of_raised():
    class FailingOld:
        def test_filters(self, *args):
            raise BatfishQueryError("testFilters", "no such filter")
    point = _decision_hop(firewall_trace("DENIED_OUT", node="fw-old"), {"DENIED"})
    result = lookup_policy(FailingOld(), point, {"src": "a", "dst": "b", "protocol": "TCP", "port": 1})
    assert result["lookup"]["status"] == "query_failed" and result["policy_id"] is None


# ------------------------------------------------------------------------------------------------ consumers
def req_result(trace, src="10.0.0.10", dst="10.0.0.20", port=443):
    return {"status": "fail", "flows": [{"src": src, "src_label": "A", "dst": dst, "dst_label": "B", "start": "client",
                                         "protocol": "TCP", "port": port, "dispositions": [trace["disposition"]],
                                         "traces": [trace]}]}


def test_diagnosis_policy_deny_issue_key_and_policy_refs_are_unchanged_by_the_exact_lookup():
    trace = fw_trace("perimeter-3", "dmz1", "inside4", "interface~inside4~OUTGOING_FILTER", "EGRESS_FILTER", "DENIED",
                     pkt("10.0.0.10", "10.0.0.20"))
    rows = [{"Filter_Name": "interface~inside4~OUTGOING_FILTER", "Action": "DENY", "Trace": "Matched policy named blk: 61"}]
    exact_gw = ExactGateway({("perimeter-3", rows[0]["Filter_Name"], "10.0.0.10", "10.0.0.20", 443): rows})
    [exact] = diagnose(exact_gw, {"REQ-9": req_result(trace)}, {"REQ-9": "allow"})
    legacy_trace = {**trace, "hops": [{**h, "steps": [{k: v for k, v in s.items() if k not in ("packet",)}
                                                      for s in h["steps"]]} for h in trace["hops"]]}
    [legacy] = diagnose(ExactGateway(legacy=rows), {"REQ-9": req_result(legacy_trace)}, {"REQ-9": "allow"})
    for f in (exact, legacy):
        assert f["type"] == "policy_deny" and f["grouping_key"] == "perimeter-3:policy:61"
        assert "policy 61 (blk)" in f["summary"]
    assert issue_key(exact)[0] == issue_key(legacy)[0] == "policy_deny|perimeter-3|61"
    this = {"src": "10.0.0.10", "dst": "10.0.0.20", "protocol": "TCP", "port": 443, "start": "client"}
    assert policy_refs_of(exact["evidence"], this, "perimeter-3") == policy_refs_of(legacy["evidence"], this, "perimeter-3")
    assert exact["evidence"]["policy"]["lookup"]["status"] == "verified"
    assert legacy["evidence"]["policy"]["lookup"]["status"] == "legacy"


def test_a_contradicting_lookup_leaves_a_denied_flow_failing_without_naming_a_policy():
    trace = fw_trace("perimeter-3", "dmz1", "inside4", "interface~inside4~OUTGOING_FILTER", "EGRESS_FILTER", "DENIED",
                     pkt("10.0.0.10", "10.0.0.20"))
    rows = [{"Filter_Name": "interface~inside4~OUTGOING_FILTER", "Action": "PERMIT", "Trace": "Matched policy named a: 8"}]
    gw = ExactGateway({("perimeter-3", rows[0]["Filter_Name"], "10.0.0.10", "10.0.0.20", 443): rows})
    [f] = diagnose(gw, {"REQ-9": req_result(trace)}, {"REQ-9": "allow"})
    assert f["type"] == "no_policy_permits" and f["grouping_key"] is None and "policy 8" not in f["summary"]
    assert f["evidence"]["policy"]["lookup"]["status"] == "mismatch"
    assert issue_key(f)[0].startswith("no_permit|") or not issue_key(f)[0].startswith("policy_deny")


def test_a_failed_lookup_on_forbidden_traffic_keeps_it_forbidden_traffic():
    trace = fw_trace("perimeter-3", "dmz1", "inside4", "interface~inside4~OUTGOING_FILTER", "EGRESS_FILTER", "PERMITTED",
                     pkt("10.0.0.10", "10.0.0.20"))
    gw = ExactGateway(fail=BatfishQueryError("testFilters", "engine said no"))
    result = req_result(trace)
    [f] = diagnose(gw, {"REQ-X": result}, {"REQ-X": "deny"})
    assert f["type"] == "excess_access" and f["grouping_key"] is None
    assert "permitting rule was not identified" in f["summary"]
    assert f["evidence"]["violations"][0]["policy"]["lookup"]["status"] == "query_failed"


# ------------------------------------------------------------------------------------------------ through the API
class ExactLookupBatfish(FakeBatfish):
    """REQ-01 of the test package crosses `node`: denied by `policy` (exact lookup), or permitted when `permit`."""

    def __init__(self, node="fw1", in_if="port1", out_if="port2", policy=("7", "block-web"), permit=False,
                 lookup_fails=False, lookup_disagrees=False):
        super().__init__()
        self.node, self.in_if, self.out_if, self.policy, self.permit = node, in_if, out_if, policy, permit
        self.lookup_fails, self.lookup_disagrees = lookup_fails, lookup_disagrees
        self.exact_calls, self.legacy_calls = [], []

    def reachability(self, src, dst, start, protocol, port):
        action = "PERMITTED" if self.permit else "DENIED"
        return [fw_trace(self.node, self.in_if, self.out_if, f"interface~{self.out_if}~OUTGOING_FILTER", "EGRESS_FILTER",
                         action, pkt(src, dst, 50123, port or 0, protocol))]

    def test_filter_packet(self, node, filter_name, start, packet):
        self.exact_calls.append((node, filter_name, start, packet["dstIp"]))
        packet_headers(packet)
        if self.lookup_fails:
            raise BatfishQueryError("testFilters", "engine could not answer")
        allowed = self.permit != self.lookup_disagrees
        return [{"Filter_Name": filter_name, "Action": "PERMIT" if allowed else "DENY", "Line_Content": "line:1",
                 "Trace": f"Matched policy named {self.policy[1]}: {self.policy[0]}"}]

    def test_filters(self, *args):
        self.legacy_calls.append(args)
        return [{"Action": "PERMIT", "Trace": "Matched policy named WRONG: 999"}]


def analyse(client, make_user, fake, bf):
    fake["bf"] = bf
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    assert client.get(f"/runs/{run_id}").json()["status"] == "done"
    return headers, run_id


@pytest.mark.parametrize("node, in_if, out_if, policy", [("fw1", "port1", "port2", ("7", "block-web")),
                                                         ("core-gw-2", "ge-0/0/1", "ge-0/0/7", ("412", "drop-app"))])
def test_analysis_findings_issue_keys_and_stored_traces_through_the_exact_lookup(client, make_user, fake, db_factory,
                                                                                 node, in_if, out_if, policy):
    bf = ExactLookupBatfish(node, in_if, out_if, policy)
    _, run_id = analyse(client, make_user, fake, bf)
    [finding] = client.get(f"/runs/{run_id}/findings").json()
    assert finding["type"] == "policy_deny" and f"policy {policy[0]} ({policy[1]})" in finding["summary"]
    detail = client.get(f"/findings/{finding['id']}").json()
    ev = detail["evidence"]
    assert ev["policy"]["policy_id"] == policy[0] and ev["policy"]["lookup"]["status"] == "verified"
    assert ev["decision_point"]["packet"]["dstPort"] == 443
    assert issue_key({"type": finding["type"], "node": node, "evidence": ev,
                      "requirement_codes": finding["requirement_codes"]})[0] == f"policy_deny|{node}|{policy[0]}"
    assert bf.legacy_calls == [] and bf.exact_calls
    assert {c[2] for c in bf.exact_calls} == {f"@enter({node}[{in_if}])"}
    stored = [r.detail for r in db_factory().scalars(select(RequirementResult)) if r.detail and r.detail.get("flows")]
    step = next(s for d in stored for f in d["flows"] for t in f["traces"] for h in t["hops"] for s in h["steps"]
                if s.get("filter"))
    assert ORIGINAL_KEYS <= set(step) and step["packet"]["dstIp"]


def test_a_disagreeing_lookup_through_the_api_keeps_the_failure_and_names_no_policy(client, make_user, fake):
    _, run_id = analyse(client, make_user, fake, ExactLookupBatfish(lookup_disagrees=True))
    req = {r["code"]: r for r in client.get(f"/runs/{run_id}/requirements").json()}["REQ-01"]
    assert req["status"] == "fail"
    [finding] = client.get(f"/runs/{run_id}/findings").json()
    assert finding["type"] == "no_policy_permits" and "policy 7" not in finding["summary"]


def test_path_test_with_a_failed_lookup_stays_accepted_and_records_the_uncertainty(client, make_user, fake):
    headers, run_id = analyse(client, make_user, fake, ExactLookupBatfish(permit=True, lookup_fails=True))
    result = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()
    assert result["outcome"] == "accepted" and result["dispositions"] == ["ACCEPTED"]
    decision = result["decision"]
    assert decision["effect"] == "permitted" and decision["policy_id"] is None and decision["action"] is None
    assert decision["lookup"]["status"] == "query_failed" and decision["filter"] == "interface~port2~OUTGOING_FILTER"


def test_path_test_decision_carries_the_exact_filter_line_and_packet(client, make_user, fake):
    headers, run_id = analyse(client, make_user, fake, ExactLookupBatfish())
    decision = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()["decision"]
    assert decision["policy_id"] == "7" and decision["effect"] == "denied" and decision["line"] == "line:1"
    assert decision["lookup"]["status"] == "verified" and decision["packet_checked"]["srcPort"] == 50123
    assert decision["verified_for"]["port"] == PATH["port"]


def test_ai_explanation_checks_behave_the_same_through_the_exact_lookup(client, make_user, fake, llm):
    headers, run_id = analyse(client, make_user, fake, ExactLookupBatfish())
    answer = ask(client, headers, run_id).json()
    assert answer["passed"] and answer["attempts"] == 1 and answer["evidence"]["decision"]["policy_id"] == "7"
    assert "DECIDING POLICY: 7 (block-web)" in llm["llm"].calls[0]["messages"][1]["content"]
    llm["llm"] = FakeLLM(EXPLAIN_OK.replace("policy 7", "policy 75"), EXPLAIN_OK)
    again = ask(client, headers, run_id).json()
    assert again["attempts"] == 2
    assert "policy 75, which is not in the evidence" in llm["llm"].calls[1]["messages"][1]["content"]


def test_simulation_lab_verifies_a_fix_with_exact_lookup_traces(client, make_user, fake, db_factory):
    from pathlib import Path

    from tests.test_simulation_api import NO_SHUT, shut_package

    class ShutAware(ExactLookupBatfish):
        def load_snapshot(self, network, snapshot, network_dir):
            super().load_snapshot(network, snapshot, network_dir)
            self.permit = "\n shutdown" not in (Path(network_dir) / "configs" / "sw1.cfg").read_text()

        def reachability(self, src, dst, start, protocol, port):
            if self.permit:
                return super().reachability(src, dst, start, protocol, port)
            steps = [F.Step(F.EnterInputIfaceStepDetail("Gi0/1", "default"), "RECEIVED"),
                     F.Step(F.ArpErrorStepDetail("Gi0/2", "10.0.0.20"), "NEIGHBOR_UNREACHABLE")]
            return [trace_to_dict(F.Trace("NEIGHBOR_UNREACHABLE", [F.Hop("sw1", steps)]))]

    fake["bf"] = ShutAware(permit=True)
    headers, snapshot = sign_in_and_upload(client, make_user, files=shut_package())
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    [finding] = client.get(f"/runs/{run_id}/findings").json()
    assert finding["type"] == "port_shutdown"
    candidate = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": NO_SHUT}).json()
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["candidate_run"]["status"] == "done" and view["comparison"]["verdict"] == "fix_works"
    assert view["comparison"]["groups"]["fixed"] == ["REQ-01"]
    base_steps = [s for r in db_factory().scalars(select(RequirementResult).where(RequirementResult.run_id == run_id))
                  for f in (r.detail or {}).get("flows", []) for t in f["traces"] for h in t["hops"] for s in h["steps"]]
    assert any(s["next_hop"] == "10.0.0.20" for s in base_steps)               # diagnosis v3 evidence kept
