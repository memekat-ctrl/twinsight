"""Cisco IOS router access-lists (4 Dec 2026): the diagnosis names the router's named ACL, the interface and direction
and the exact deciding entry when verified, distinguishes an explicit entry from the implicit deny, reports the entry as
unverified when the evidence only shows the interface ACL blocked the flow, and Simulation Lab can remove one verified
entry through the normal candidate pipeline. The ASA and FortiGate paths are untouched (their suites still run)."""
import json
from pathlib import Path

import pytest
from pybatfish.datamodel import flow as F

from app.schemas.simulation import CandidateRequest
from app.services import asa_acl, ios_acl
from app.services.batfish_gateway import trace_to_dict
from tests.package_factory import package_files
from tests.test_analysis_api import FakeBatfish, fake, sign_in_and_upload  # noqa: F401
from tests.test_asa_acl import finding as asa_finding, llm  # noqa: F401
from tests.test_evidence_preservation import pkt

RIYADH = """version 15.2
hostname riyadh
!
ip routing
!
interface Ethernet0/0
 ip address 192.168.120.5 255.255.255.252
 no shutdown
!
interface Ethernet0/2
 ip address 192.168.80.1 255.255.255.0
 ip access-group BRANCH-LAN-IN in
 no shutdown
!
router ospf 1
 network 192.168.80.0 0.0.0.255 area 0
!
ip access-list extended BRANCH-LAN-IN
 remark planted fault
 deny icmp host 192.168.80.3 host 192.168.100.3
 permit ip any any
!
access-list 101 permit ip 192.168.80.0 0.0.0.255 192.168.100.0 0.0.0.255
end
"""
DENY = "deny icmp host 192.168.80.3 host 192.168.100.3"
CONFIGS = {"riyadh": RIYADH}


def test_parse_reads_named_and_numbered_lists_and_interface_bindings():
    p = ios_acl.parse(RIYADH)
    assert p["platform"] == "ios"
    acl = p["acls"]["BRANCH-LAN-IN"]
    assert acl["form"] == "named" and acl["kind"] == "extended"
    assert [(e["index"], e["body"]) for e in acl["entries"]] == [(1, DENY), (2, "permit ip any any")]
    assert acl["entries"][0]["fields"] == {"action": "deny", "protocol": "icmp", "source": "host 192.168.80.3", "source_port": None,
                                           "destination": "host 192.168.100.3", "destination_port": None, "flags": [], "trailing": None}
    assert acl["remarks"][0]["text"] == "remark planted fault"
    assert acl["bindings"] == [{"acl": "BRANCH-LAN-IN", "direction": "in", "interface": "Ethernet0/2", "nameif": "Ethernet0/2"}]
    assert p["acls"]["101"]["form"] == "numbered" and p["acls"]["101"]["entries"][0]["body"].startswith("permit ip 192.168.80.0")
    assert not ios_acl.is_ios("ASA Version 9.1(5)16\nhostname fw\ninterface Ethernet0\n") and not ios_acl.is_ios("config system global\nend\n")


def test_sequence_numbers_are_read_and_ignored_for_matching():
    seq = RIYADH.replace(" deny icmp host", " 10 deny icmp host").replace(" permit ip any any", " 20 permit ip any any")
    p = ios_acl.parse(seq)
    assert [(e["seq"], e["body"]) for e in p["acls"]["BRANCH-LAN-IN"]["entries"]] == [(10, DENY), (20, "permit ip any any")]
    assert ios_acl.match_entry(p, "BRANCH-LAN-IN", DENY)["entry"]["index"] == 1
    assert ios_acl.match_entry(p, "BRANCH-LAN-IN", "10 " + DENY)["entry"]["index"] == 1


@pytest.mark.parametrize("content, status, index", [
    (DENY, "verified", 1), ("deny   icmp host 192.168.80.3   host 192.168.100.3", "verified", 1), ("permit ip any any", "verified", 2),
    ("default", "implicit", None), (None, "implicit", None), ("deny tcp any any", "no_match", None),
])
def test_engine_line_content_maps_onto_one_entry_or_not(content, status, index):
    m = ios_acl.match_entry(ios_acl.parse(RIYADH), "BRANCH-LAN-IN", content)
    assert m["status"] == status and (m["entry"] or {}).get("index") == index


def test_delete_removes_one_entry_of_a_named_extended_list_only():
    new, problems = ios_acl.delete_entry(RIYADH, "BRANCH-LAN-IN", 1, DENY)
    assert problems == [] and DENY not in new and " permit ip any any" in new and "remark planted fault" in new
    assert "ip access-group BRANCH-LAN-IN in" in new                                  # the binding stays
    crlf, _ = ios_acl.delete_entry(RIYADH.replace("\n", "\r\n"), "BRANCH-LAN-IN", 1)
    assert "\r\n" in crlf and DENY not in crlf
    assert "reads" in ios_acl.delete_entry(RIYADH, "BRANCH-LAN-IN", 1, "deny ip any any")[1][0]
    assert "no entry 5" in ios_acl.delete_entry(RIYADH, "BRANCH-LAN-IN", 5)[1][0]
    assert "numbered list" in ios_acl.delete_entry(RIYADH, "101", 1)[1][0]
    assert "not in this configuration" in ios_acl.delete_entry(RIYADH, "NOPE", 1)[1][0]
    assert "not a Cisco IOS router" in ios_acl.delete_entry("ASA Version 9.1(5)16\nhostname fw\ninterface Ethernet0\n", "X", 1)[1][0]
    assert "not a Cisco ASA" in asa_acl.delete_entry(RIYADH, "BRANCH-LAN-IN", 1)[1][0]   # and the ASA editor refuses a router


def test_the_change_schema_rejects_unknown_operations():
    ok = CandidateRequest(change={"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "delete_entry", "entry_index": 1, "entry_text": DENY})
    assert ok.change.operation == "delete_entry"
    with pytest.raises(ValueError):
        CandidateRequest(change={"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "edit_entry", "entry_index": 2})


# ------------------------------------------------------------------------------------------------ findings
def finding(line_content, lookup_status="verified"):
    f = asa_finding(line_content, lookup_status, filter_name="BRANCH-LAN-IN", node="riyadh")
    f["evidence"]["requirement_codes"] = ["GT-REQ-03"]
    f["evidence"]["flow"] = {"src": "192.168.80.3", "dst": "192.168.100.3", "protocol": "ICMP", "port": None, "src_label": "R-PC", "dst_label": "DU-PC"}
    f["evidence"]["decision_point"].update({"input_interface": "Ethernet0/2", "output_interface": "Ethernet0/0"})
    return f


NO_LATER = RIYADH.replace(" permit ip any any\n", " permit tcp any any eq 443\n")


def test_explicit_deny_names_the_router_acl_interface_direction_and_entry():
    out = asa_acl.refine_finding(finding(DENY), {"riyadh": NO_LATER})
    assert out["type"] == "policy_deny" and out["evidence"]["policy"]["policy_id"] == "BRANCH-LAN-IN#1"
    entry = out["evidence"]["acl_entry"]
    assert entry["platform"] == "ios" and entry["verified"] is True and entry["index"] == 1 and entry["body"] == DENY
    assert entry["bindings"] == [{"acl": "BRANCH-LAN-IN", "direction": "in", "interface": "Ethernet0/2", "nameif": "Ethernet0/2"}]
    assert out["title"] == "Required access blocked by a router access-list entry"
    assert out["summary"] == ("GT-REQ-03: R-PC → DU-PC ICMP is blocked at RIYADH by router access-list BRANCH-LAN-IN entry 1 "
                              "(applied in on Ethernet0/2): " + DENY + ".")
    assert entry["later_permit"]["status"] == "none" and "acl_order" not in out["evidence"]


def test_implicit_deny_is_told_apart_from_an_explicit_entry():
    out = asa_acl.refine_finding(finding("default"), CONFIGS)
    assert out["type"] == "no_policy_permits" and out["evidence"]["acl_entry"]["status"] == "implicit"
    assert out["title"] == "Required access blocked: no router access-list entry permits it"
    assert out["summary"] == ("GT-REQ-03: R-PC → DU-PC ICMP is blocked at RIYADH: no entry of router access-list BRANCH-LAN-IN "
                              "(applied in on Ethernet0/2) permits it, so the access-list's implicit deny applies.")


@pytest.mark.parametrize("content, lookup_status, reason_part", [
    ("deny icmp host 1.1.1.1 host 2.2.2.2", "verified", "matches no entry of access-list BRANCH-LAN-IN"),
    (DENY, "legacy", "the lookup was legacy"),
    ("__none__", "no_rows", "did not report which entry decided"),
])
def test_when_only_the_interface_acl_is_known_the_entry_is_reported_unverified(content, lookup_status, reason_part):
    out = asa_acl.refine_finding(finding(content, lookup_status), CONFIGS)
    assert out["type"] == "no_policy_permits" and out["evidence"]["acl_entry"]["verified"] is False
    assert out["title"] == "Traffic denied at RIYADH; deciding ACL entry unverified"
    assert out["summary"].startswith("GT-REQ-03: R-PC → DU-PC ICMP is denied at RIYADH by router access-list BRANCH-LAN-IN (applied in on Ethernet0/2)")
    assert reason_part in out["summary"] and "Choose the entry manually" in out["summary"]


def test_the_ai_explanation_facts_carry_the_same_entry_as_the_alert():
    from app.services.ai_explain import build_facts  # the facts builder reads the stored finding; exercised end to end below
    assert build_facts  # (presence; the API test below asserts the fact line)


# ------------------------------------------------------------------------------------------------ end to end
class IosBatfish(FakeBatfish):
    """R-PC → DU-PC enters Riyadh Ethernet0/2 where BRANCH-LAN-IN (read from the LOADED config, file order) decides;
    a second requirement (D-PC → DU-PC) always fails for another reason (no route), so a repair of the ACL must not
    touch it."""

    def load_snapshot(self, network, snapshot, network_dir):
        super().load_snapshot(network, snapshot, network_dir)
        self.riyadh = (Path(network_dir) / "configs" / "riyadh.cfg").read_text()

    def _decide(self, src, dst, protocol):
        p = ios_acl.parse(self.riyadh)
        for e in p["acls"]["BRANCH-LAN-IN"]["entries"]:
            f = e["fields"]
            if f is None:
                continue
            if f["protocol"] not in ("ip", protocol.lower()):
                continue
            if f["source"] in ("any", f"host {src}") and f["destination"] in ("any", f"host {dst}"):
                return f["action"].upper(), e["text"]
        return "DENY", "default"

    def reachability(self, src, dst, start, protocol, port):
        packet = pkt(src, dst, dport=port or 0, proto=protocol.upper(), node=start)
        if src == "192.168.90.3":                                   # D-PC: no route at Doha, unrelated to the ACL
            return [trace_to_dict(F.Trace("NO_ROUTE", [F.Hop("d-pc", [F.Step(F.OriginateStepDetail("default"), "ORIGINATED")]),
                                                        F.Hop("doha", [F.Step(F.RoutingStepDetail([], None, None, None), "NO_ROUTE")])]))]
        action, line = self._decide(src, dst, protocol)
        hops = [F.Hop("r-pc", [F.Step(F.OriginateStepDetail("default"), "ORIGINATED")])]
        steps = [F.Step(F.EnterInputIfaceStepDetail("Ethernet0/2", "default"), "RECEIVED"),
                 F.Step(F.FilterStepDetail("BRANCH-LAN-IN", "INGRESS_FILTER", "Ethernet0/2", packet), "PERMITTED" if action == "PERMIT" else "DENIED")]
        if action == "PERMIT":
            steps += [F.Step(F.RoutingStepDetail([], None, None, "Ethernet0/0"), "FORWARDED"), F.Step(F.ExitOutputIfaceStepDetail("Ethernet0/0", None), "TRANSMITTED")]
            hops += [F.Hop("riyadh", steps), F.Hop("du-pc", [F.Step(F.EnterInputIfaceStepDetail("Gi0/0", "default"), "RECEIVED")])]
            return [trace_to_dict(F.Trace("ACCEPTED", hops))]
        hops.append(F.Hop("riyadh", steps))
        return [trace_to_dict(F.Trace("DENIED_IN", hops))]

    def test_filter_packet(self, node, filter_name, start, packet):
        action, line = self._decide(packet["srcIp"], packet["dstIp"], str(packet.get("ipProtocol") or "ICMP"))
        return [{"Node": node, "Filter_Name": filter_name, "Action": action, "Line_Content": line, "Trace": f"Matched line {line}"}]


def ios_package():
    files = package_files()
    host = lambda i, ip: {"id": i, "display_name": i.upper(), "batfish_node": i, "config_file": f"network/configs/{i}.cfg",
                          "interfaces": ["GigabitEthernet0/0"], "ip": ip, "prefix_length": 24, "zone": "Branch", "role": "host"}
    files["package/assets.json"]["assets"] = [
        host("r-pc", "192.168.80.3"), host("du-pc", "192.168.100.3"), host("d-pc", "192.168.90.3"),
        {"id": "riyadh", "display_name": "Riyadh", "batfish_node": "riyadh", "config_file": "network/configs/riyadh.cfg",
         "interfaces": ["Ethernet0/0", "Ethernet0/2"], "zone": "Branch", "role": "router"},
        {"id": "doha", "display_name": "Doha", "batfish_node": "doha", "config_file": "network/configs/doha.cfg",
         "interfaces": ["Ethernet0/2"], "zone": "Branch", "role": "router"}]
    files["package/requirements.json"] = {
        "schema_version": 1, "scopes": {"r-pc": {"prefix": "192.168.80.3/32"}, "du-pc": {"prefix": "192.168.100.3/32"}, "d-pc": {"prefix": "192.168.90.3/32"}},
        "access": [{"id": "GT-REQ-03", "sources": ["r-pc"], "destinations": ["du-pc"], "ip_protocols": ["ICMP"], "destination_ports": [], "expected": "allow", "enforced_by": []},
                   {"id": "GT-REQ-05", "sources": ["d-pc"], "destinations": ["du-pc"], "ip_protocols": ["ICMP"], "destination_ports": [], "expected": "allow", "enforced_by": []}],
        "services": [], "interfaces": []}
    files["package/network/batfish/layer1_topology.json"] = {"edges": [
        {"node1": {"hostname": "riyadh", "interfaceName": "Ethernet0/2"}, "node2": {"hostname": "r-pc", "interfaceName": "GigabitEthernet0/0"}},
        {"node1": {"hostname": "riyadh", "interfaceName": "Ethernet0/0"}, "node2": {"hostname": "du-pc", "interfaceName": "GigabitEthernet0/0"}},
        {"node1": {"hostname": "doha", "interfaceName": "Ethernet0/2"}, "node2": {"hostname": "d-pc", "interfaceName": "GigabitEthernet0/0"}}]}
    files["package/evidence/services.json"] = {"schema_version": 1, "records": []}
    files["package/evidence/interfaces.json"] = {"schema_version": 1, "records": []}
    for old in ("pc-a", "srv-1", "sw1"):
        files.pop(f"package/network/configs/{old}.cfg")
    for i, ip in (("r-pc", "192.168.80.3"), ("du-pc", "192.168.100.3"), ("d-pc", "192.168.90.3")):
        files[f"package/network/configs/{i}.cfg"] = f"hostname {i}\n!\ninterface GigabitEthernet0/0\n ip address {ip} 255.255.255.0\n!\nend\n"
    files["package/network/configs/riyadh.cfg"] = RIYADH
    files["package/network/configs/doha.cfg"] = "version 15.2\nhostname doha\n!\ninterface Ethernet0/2\n ip address 192.168.90.1 255.255.255.0\n!\nend\n"
    return files


def analysed(client, make_user, fake):
    fake["bf"] = IosBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, "analyst@example.com", files=ios_package())
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    assert client.get(f"/runs/{run_id}").json()["status"] == "done"
    return headers, snapshot, run_id, client.get(f"/runs/{run_id}/findings").json()


def results(client, run_id):
    return {r["code"]: r["status"] for r in client.get(f"/runs/{run_id}/requirements").json()}


def test_alert_evidence_explanation_facts_and_form_data_all_name_the_same_entry(client, make_user, fake, db_factory):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    assert results(client, run_id) == {"GT-REQ-03": "fail", "GT-REQ-05": "fail"}
    [f] = [x for x in findings if x["type"] == "policy_deny"]
    assert f["device"].lower() == "riyadh" and "router access-list BRANCH-LAN-IN entry 1 (applied in on Ethernet0/2): " + DENY in f["summary"]
    detail = client.get(f"/findings/{f['id']}").json()
    assert detail["supported_changes"] == ["ios_acl"] and detail["evidence"]["acl_entry"]["platform"] == "ios"
    # the AI explanation reads the same stored evidence
    from app.models import Finding
    from app.services.ai_explain import build_facts
    facts = build_facts(db_factory(), db_factory().get(Finding, f["id"]))
    assert ("DECIDING ACCESS-LIST ENTRY (verified against the uploaded configuration): router access-list BRANCH-LAN-IN entry 1, "
            "applied in on Ethernet0/2: " + DENY) in facts.lines
    assert "BRANCH-LAN-IN" in facts.must_mention and not any(l.startswith("DECIDING POLICY") for l in facts.lines)
    view = client.get(f"/findings/{f['id']}/devices/riyadh/acls", headers=headers).json()
    assert view["platform"] == "ios" and view["deciding"]["index"] == 1 and view["deciding"]["platform"] == "ios"
    acl = next(a for a in view["acls"] if a["name"] == "BRANCH-LAN-IN")
    assert acl["bindings"] == [{"direction": "in", "nameif": "Ethernet0/2", "interface": "Ethernet0/2"}] and [e["body"] for e in acl["entries"]] == [DENY, "permit ip any any"]


def test_removing_only_the_planted_icmp_deny_restores_the_requirement_and_worsens_nothing(client, make_user, fake):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    candidate = client.post(f"/findings/{f['id']}/candidates", headers=headers, json={"change": {
        "type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "delete_entry", "entry_index": 1, "entry_text": DENY}}).json()
    assert candidate["validation"] == "valid", candidate["validation_notes"]
    [changed] = candidate["changed_files"]
    assert changed["file"] == "network/configs/riyadh.cfg"
    assert f"- {DENY}" in changed["diff"] and "permit ip any any" not in [l[1:].strip() for l in changed["diff"].splitlines() if l.startswith(("-", "+")) and not l.startswith(("---", "+++"))]
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["comparison"]["verdict"] == "fix_works"
    groups = view["comparison"]["groups"]
    assert groups["fixed"] == ["GT-REQ-03"] and groups.get("newly_failing", []) == [] and groups["still_failing"] == ["GT-REQ-05"]
    assert results(client, view["candidate_run"]["id"]) == {"GT-REQ-03": "pass", "GT-REQ-05": "fail"}
    stale = client.post(f"/findings/{f['id']}/candidates", headers=headers, json={"change": {
        "type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "delete_entry", "entry_index": 2, "entry_text": DENY}}).json()
    assert stale["validation"] == "rejected" and "reads 'permit ip any any'" in stale["validation_notes"][0]


def test_plain_wording():
    from app.services.plain import plain_change
    assert plain_change({"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "delete_entry", "entry_index": 1, "entry_text": DENY}) \
        == f"Remove router access-list BRANCH-LAN-IN entry 1 on riyadh ({DENY})"


# ------------------------------------------------------------------------------------------------ rule order (IOS)
FLOW = {"src": "192.168.80.3", "dst": "192.168.100.3", "protocol": "ICMP", "port": None}


def test_ios_rule_order_finding_shows_both_entries_interface_direction_and_why_the_first_won():
    out = asa_acl.refine_finding(finding(DENY), CONFIGS)        # BRANCH-LAN-IN: deny host→host icmp, then permit ip any any
    assert out["type"] == "policy_deny" and out["title"] == "Required access blocked by router access-list order"
    order = out["evidence"]["acl_order"]
    assert order["platform"] == "ios" and order["binding"] == {"acl": "BRANCH-LAN-IN", "direction": "in", "interface": "Ethernet0/2", "nameif": "Ethernet0/2"}
    assert order["deciding"] == {"index": 1, "body": DENY, "action": "deny", "how": ["source host 192.168.80.3", "destination host 192.168.100.3", "protocol icmp"]}
    assert order["later_permit"] == {"index": 2, "body": "permit ip any any", "action": "permit", "how": ["source any", "destination any", "protocol ip (any protocol)"]}
    assert order["why"] == "IOS evaluates the entries of BRANCH-LAN-IN (applied in on Ethernet0/2) in order and the first match decides, so entry 1 wins and entry 2 is never reached for this flow."
    assert order["candidate_repairs"] == ["remove entry 1", "insert a permit for exactly this flow before entry 1",
                                          "move entry 2 above entry 1 (affects every flow entry 2 matches)", "change entry 1 to permit (affects every flow entry 1 matches)"]
    assert ("A later entry, 2: permit ip any any, also matches this flow and would permit it, but entry 1 comes first and the first match "
            "decides, so entry 2 is never reached.") in out["summary"]


@pytest.mark.parametrize("variant, status, reason_part", [
    (RIYADH.replace(" permit ip any any", " permit ip 10.0.0.0 0.255.255.255 any"), "none", "no later entry"),              # wildcard excludes the source
    (RIYADH.replace(" permit ip any any", " permit tcp any any eq 443"), "none", "no later entry"),                         # other protocol
    (RIYADH.replace(" permit ip any any", " permit icmp any any echo"), "not_modelled", "cannot be read statically"),       # icmp type condition
    (RIYADH.replace(" permit ip any any", " permit tcp any any established"), "none", "no later entry"),                    # tcp ≠ icmp: definite
    (RIYADH.replace(" deny icmp host 192.168.80.3 host 192.168.100.3", " permit ip any any\n deny icmp host 192.168.80.3 host 192.168.100.3"), "cross_check_failed", "before entry"),
])
def test_ios_order_is_only_claimed_on_a_definite_static_answer(variant, status, reason_part):
    f = finding(DENY)
    if status == "cross_check_failed":
        f["evidence"]["policy"]["evidence"][0]["Line_Content"] = DENY     # engine says entry 2 (the deny) decided; the reader disagrees
    out = asa_acl.refine_finding(f, {"riyadh": variant})
    entry = out["evidence"]["acl_entry"]
    if status == "cross_check_failed":
        assert entry["later_permit"]["status"] == "cross_check_failed" and "acl_order" not in out["evidence"]
    else:
        assert out["title"] == "Required access blocked by a router access-list entry" and "acl_order" not in out["evidence"]
        assert entry["later_permit"]["status"] == status and reason_part in entry["later_permit"]["reason"]


def test_ios_static_reader_handles_wildcards_ports_names_and_refuses_what_it_cannot_read():
    e = lambda body: ios_acl.parse(f"version 15.2\nhostname r\ninterface Ethernet0/0\n!\nip access-list extended X\n {body}\n")["acls"]["X"]["entries"][0]
    m = lambda body, **fl: ios_acl.entry_matches(e(body), {**FLOW, **fl})[0]
    assert m("permit ip any any") is True and m("permit icmp host 192.168.80.3 host 192.168.100.3") is True
    assert m("permit ip 192.168.80.0 0.0.0.255 192.168.100.0 0.0.0.255") is True and m("permit ip 192.168.80.0 0.0.0.255 10.0.0.0 0.255.255.255") is False
    assert m("permit ip 192.168.0.0 0.0.255.255 any") is True and m("permit ip 192.168.81.0 0.0.0.255 any") is False
    assert m("permit tcp any any eq 443", protocol="TCP", port=443) is True and m("permit tcp any any eq www", protocol="TCP", port=80) is True
    assert m("permit tcp any any range 400 500", protocol="TCP", port=443) is True and m("permit tcp any any eq 22", protocol="TCP", port=443) is False
    assert m("permit tcp any eq 1024 any", protocol="TCP", port=443) is None                   # source port condition
    assert m("permit icmp any any echo") is None and m("permit ip any any log") is True and m("permit tcp any any established", protocol="TCP", port=443) is None
    assert m("permit ip object-group X any") is None and m("permit ospf any any") is None


# ------------------------------------------------------------------------------------------------ insertion (IOS)
PERMIT = {"action": "permit", "protocol": "icmp", "source": "host 192.168.80.3", "destination": "host 192.168.100.3"}


def entries(text):
    return [e["text"] for e in ios_acl.parse(text)["acls"]["BRANCH-LAN-IN"]["entries"]]


def test_insert_before_after_and_end_without_sequence_numbers_keeps_file_order():
    before, p1 = ios_acl.insert_entry(RIYADH, "BRANCH-LAN-IN", "before", 1, PERMIT, DENY)
    after, p2 = ios_acl.insert_entry(RIYADH, "BRANCH-LAN-IN", "after", 1, PERMIT, DENY)
    end, p3 = ios_acl.insert_entry(RIYADH, "BRANCH-LAN-IN", "end", None, PERMIT)
    assert p1 == p2 == p3 == []
    new = "permit icmp host 192.168.80.3 host 192.168.100.3"
    assert entries(before) == [new, DENY, "permit ip any any"] and entries(after) == [DENY, new, "permit ip any any"] and entries(end)[-1] == new
    assert " remark planted fault\n permit icmp" in before                 # inserted inside the block, one-space indented like its neighbours
    crlf, _ = ios_acl.insert_entry(RIYADH.replace("\n", "\r\n"), "BRANCH-LAN-IN", "before", 1, PERMIT)
    assert "\r\n permit icmp host 192.168.80.3 host 192.168.100.3\r\n" in crlf


def test_insert_with_sequence_numbers_picks_a_free_number_or_refuses_clearly():
    seq = RIYADH.replace(" deny icmp host", " 10 deny icmp host").replace(" permit ip any any", " 20 permit ip any any")
    assert entries(ios_acl.insert_entry(seq, "BRANCH-LAN-IN", "before", 1, PERMIT)[0])[0] == "5 permit icmp host 192.168.80.3 host 192.168.100.3"
    assert entries(ios_acl.insert_entry(seq, "BRANCH-LAN-IN", "after", 1, PERMIT)[0])[1] == "15 permit icmp host 192.168.80.3 host 192.168.100.3"
    assert entries(ios_acl.insert_entry(seq, "BRANCH-LAN-IN", "end", None, PERMIT)[0])[-1] == "30 permit icmp host 192.168.80.3 host 192.168.100.3"
    tight = RIYADH.replace(" deny icmp host", " 10 deny icmp host").replace(" permit ip any any", " 11 permit ip any any")
    new, problems = ios_acl.insert_entry(tight, "BRANCH-LAN-IN", "after", 1, PERMIT)
    assert new is None and problems == ["No free sequence number between 10 and 11 in access-list BRANCH-LAN-IN; the position cannot be "
                                        "represented safely. Resequence the list (ip access-list resequence) and upload again."]
    mixed = RIYADH.replace(" deny icmp host", " 10 deny icmp host")
    assert "mixes numbered and unnumbered entries" in ios_acl.insert_entry(mixed, "BRANCH-LAN-IN", "before", 1, PERMIT)[1][0]


@pytest.mark.parametrize("spec, acl, message", [
    ({**PERMIT, "source": "any", "destination": "any"}, "BRANCH-LAN-IN", "cannot both be any"),
    ({**PERMIT, "protocol": "tcp"}, "BRANCH-LAN-IN", "needs a destination port"),
    ({**PERMIT, "port": "443"}, "BRANCH-LAN-IN", "only valid with tcp or udp"),
    ({**PERMIT, "source": "192.168.80.3"}, "BRANCH-LAN-IN", "not in the supported form"),
    ({**PERMIT, "source": "object DMZ-WEB"}, "BRANCH-LAN-IN", "not in the supported form"),
    (PERMIT, "101", "named extended access-lists only"),
    ({"action": "permit", "protocol": "ip", "source": "any", "destination": "host 10.1.1.1"}, "NOPE", "not in this configuration"),
])
def test_insert_refuses_wide_unknown_or_unsupported_entries(spec, acl, message):
    new, problems = ios_acl.insert_entry(RIYADH, acl, "before", 1, spec)
    assert new is None and any(message in p for p in problems), problems


def test_insert_needs_an_applied_list_and_refuses_a_stale_anchor():
    unbound = RIYADH.replace(" ip access-group BRANCH-LAN-IN in\n", "")
    assert "not applied with ip access-group" in ios_acl.insert_entry(unbound, "BRANCH-LAN-IN", "before", 1, PERMIT)[1][0]
    assert "reads 'deny icmp" in ios_acl.insert_entry(RIYADH, "BRANCH-LAN-IN", "before", 1, PERMIT, "deny ip any any")[1][0]
    assert "already contains exactly this entry" in ios_acl.insert_entry(RIYADH, "BRANCH-LAN-IN", "before", 1, {"action": "permit", "protocol": "ip", "source": "any", "destination": "any"})[1][0] \
        or "cannot both be any" in ios_acl.insert_entry(RIYADH, "BRANCH-LAN-IN", "before", 1, {"action": "permit", "protocol": "ip", "source": "any", "destination": "any"})[1][0]


def simulate(client, headers, finding_id, change):
    candidate = client.post(f"/findings/{finding_id}/candidates", headers=headers, json={"change": change}).json()
    assert candidate["validation"] == "valid", candidate.get("validation_notes")
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    return candidate, client.get(f"/candidates/{candidate['id']}").json()


def test_the_same_narrow_permit_above_the_deny_restores_the_flow_and_below_leaves_it_blocked(client, make_user, fake):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    assert f["title"] == "Required access blocked by router access-list order"          # the later permit ip any any is shown
    base = {"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "insert_entry", "entry_index": 1, "entry_text": DENY, "entry": PERMIT}
    above, above_view = simulate(client, headers, f["id"], {**base, "position": "before"})
    assert "+ permit icmp host 192.168.80.3 host 192.168.100.3" in above["changed_files"][0]["diff"]
    assert above_view["comparison"]["verdict"] == "fix_works" and results(client, above_view["candidate_run"]["id"]) == {"GT-REQ-03": "pass", "GT-REQ-05": "fail"}
    below, below_view = simulate(client, headers, f["id"], {**base, "position": "after"})
    assert below_view["comparison"]["verdict"] != "fix_works" and results(client, below_view["candidate_run"]["id"]) == {"GT-REQ-03": "fail", "GT-REQ-05": "fail"}


def test_ai_can_propose_the_narrow_ios_permit_before_the_verified_deny(client, make_user, fake, llm):
    from tests.test_ai import FakeLLM
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    llm["llm"] = FakeLLM(json.dumps({"rationale": "Tests whether a host-to-host permit above the deny changes the ICMP requirement.",
                                     "change": {"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "insert_entry", "entry_index": 1,
                                                "entry_text": DENY, "position": "before", "entry": PERMIT}}))
    candidate = client.post(f"/findings/{f['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "valid", candidate["validation_notes"]
    prompt = llm["llm"].calls[0]["messages"][-1]["content"]
    assert "LATER PERMIT (verified statically for this flow): entry 2 of the same access-list, permit ip any any" in prompt
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    assert client.get(f"/candidates/{candidate['id']}").json()["comparison"]["verdict"] == "fix_works"


# ------------------------------------------------------------------------------------------------ move + change action (IOS)
SEQ = RIYADH.replace(" deny icmp host", " 10 deny icmp host").replace(" permit ip any any", " 20 permit ip any any")


def test_move_a_later_permit_above_the_deny_plain_and_with_sequence_numbers():
    assert entries(ios_acl.move_entry(RIYADH, "BRANCH-LAN-IN", 2, 1, "permit ip any any", DENY)[0]) == ["permit ip any any", DENY]
    moved, problems = ios_acl.move_entry(SEQ, "BRANCH-LAN-IN", 2, 1, "permit ip any any", DENY)
    assert problems == [] and entries(moved) == ["5 permit ip any any", "10 " + DENY]          # body kept, a free number between 0 and 10
    three = SEQ.replace(" 20 permit ip any any", " 20 permit tcp any any eq 443\n 30 permit ip any any")
    assert entries(ios_acl.move_entry(three, "BRANCH-LAN-IN", 3, 2)[0]) == ["10 " + DENY, "15 permit ip any any", "20 permit tcp any any eq 443"]
    assert "ip access-group BRANCH-LAN-IN in" in moved and "remark planted fault" in moved
    crlf, _ = ios_acl.move_entry(RIYADH.replace("\n", "\r\n"), "BRANCH-LAN-IN", 2, 1)
    assert "\r\n permit ip any any\r\n deny icmp" in crlf


@pytest.mark.parametrize("text, args, message", [
    (RIYADH, (1, 2), "already comes before"),
    (RIYADH, (2, 2), "two different entries"),
    (RIYADH, (2, 1, "permit tcp any any", DENY), "reads 'permit ip any any'"),
    (RIYADH, (2, 1, "permit ip any any", "deny ip any any"), "reads 'deny icmp"),
    (RIYADH, (3, 1), "no entry 3"),
    (SEQ.replace(" 10 deny", " 1 deny"), (2, 1), "No free sequence number between 0 and 1"),
    (RIYADH.replace(" deny icmp host", " 10 deny icmp host"), (2, 1), "mixes numbered and unnumbered"),
])
def test_move_refuses_stale_backward_and_unrepresentable_moves(text, args, message):
    new, problems = ios_acl.move_entry(text, "BRANCH-LAN-IN", *args)
    assert new is None and message in problems[0], problems


def test_move_is_for_named_extended_lists_only_and_for_ios_only():
    assert "named extended access-lists only" in ios_acl.move_entry(RIYADH, "101", 1, 1)[1][0] or "numbered" in ios_acl.move_entry(RIYADH, "101", 1, 1)[1][0]
    assert "not a Cisco IOS router" in ios_acl.move_entry("ASA Version 9.1(5)16\nhostname fw\ninterface Ethernet0\n", "X", 2, 1)[1][0]


def test_change_action_keeps_every_other_field_including_the_sequence_number():
    new, problems = ios_acl.set_action(RIYADH, "BRANCH-LAN-IN", 1, "permit", DENY)
    assert problems == [] and entries(new) == ["permit icmp host 192.168.80.3 host 192.168.100.3", "permit ip any any"]
    assert ios_acl.changed_rule(SEQ, "BRANCH-LAN-IN", 1, "permit") == "10 permit icmp host 192.168.80.3 host 192.168.100.3"
    logged = RIYADH.replace(" permit ip any any", " permit ip any any log")
    assert entries(ios_acl.set_action(logged, "BRANCH-LAN-IN", 2, "deny")[0])[1] == "deny ip any any log"
    assert sum(1 for a, b in zip(RIYADH.split("\n"), new.split("\n")) if a != b) == 1          # exactly one line differs
    assert "already a deny" in ios_acl.set_action(RIYADH, "BRANCH-LAN-IN", 1, "deny")[1][0]
    assert "reads 'deny icmp" in ios_acl.set_action(RIYADH, "BRANCH-LAN-IN", 1, "permit", "deny ip any any")[1][0]
    assert "must be permit or deny" in ios_acl.set_action(RIYADH, "BRANCH-LAN-IN", 1, "drop")[1][0]
    assert "named extended access-lists only" in ios_acl.set_action(RIYADH, "101", 1, "deny")[1][0]
    assert "no entry 9" in ios_acl.set_action(RIYADH, "BRANCH-LAN-IN", 9, "permit")[1][0]


def test_move_and_change_action_restore_the_flow_through_the_pipeline_and_stale_requests_are_rejected(client, make_user, fake):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    moved, mview = simulate(client, headers, f["id"], {"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "move_entry",
                                                     "entry_index": 2, "entry_text": "permit ip any any", "target_index": 1, "target_text": DENY})
    diff = moved["changed_files"][0]["diff"]
    assert "- permit ip any any" in diff and "+ permit ip any any" in diff and f"-{DENY}" not in diff.replace("- ", "-")
    assert mview["comparison"]["verdict"] == "fix_works" and results(client, mview["candidate_run"]["id"]) == {"GT-REQ-03": "pass", "GT-REQ-05": "fail"}
    flipped, fview = simulate(client, headers, f["id"], {"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "set_action",
                                                       "entry_index": 1, "entry_text": DENY, "action": "permit"})
    diff = flipped["changed_files"][0]["diff"]
    assert f"- {DENY}" in diff and "+ permit icmp host 192.168.80.3 host 192.168.100.3" in diff
    assert fview["comparison"]["verdict"] == "fix_works" and results(client, fview["candidate_run"]["id"]) == {"GT-REQ-03": "pass", "GT-REQ-05": "fail"}
    for change, message in [
        ({"operation": "move_entry", "entry_index": 2, "entry_text": "permit tcp any any", "target_index": 1}, "reads 'permit ip any any'"),
        ({"operation": "set_action", "entry_index": 1, "entry_text": DENY, "action": "deny"}, "already a deny"),
        ({"operation": "set_action", "entry_index": 1, "entry_text": "deny ip any any", "action": "permit"}, "reads 'deny icmp"),
        ({"operation": "move_entry", "entry_index": 1, "target_index": 2}, "already comes before"),
    ]:
        rejected = client.post(f"/findings/{f['id']}/candidates", headers=headers, json={"change": {"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", **change}}).json()
        assert rejected["validation"] == "rejected" and message in rejected["validation_notes"][0], rejected["validation_notes"]


def test_ai_does_not_propose_moves_or_action_changes_on_ios(client, make_user, fake, llm):
    from tests.test_ai import FakeLLM
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    flip = json.dumps({"rationale": "Tests whether permitting the entry changes the ICMP requirement.",
                       "change": {"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "set_action", "entry_index": 1, "action": "permit"}})
    llm["llm"] = FakeLLM(flip, flip)
    candidate = client.post(f"/findings/{f['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "rejected" and "set_action is a manual Simulation Lab operation" in candidate["validation_notes"][0]


def test_plain_wording_of_move_and_action_change():
    from app.services.plain import plain_change
    assert plain_change({"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "set_action", "entry_index": 1, "entry_text": DENY, "action": "permit"}) \
        == f"Change router access-list BRANCH-LAN-IN entry 1 on riyadh to permit: '{DENY}' becomes 'permit icmp host 192.168.80.3 host 192.168.100.3' — every other field of the entry is kept"
    assert plain_change({"type": "ios_acl", "device": "riyadh", "acl": "BRANCH-LAN-IN", "operation": "move_entry", "entry_index": 2, "target_index": 1, "entry_text": "permit ip any any"}).startswith(
        "Move router access-list BRANCH-LAN-IN entry 2 above entry 1 on riyadh (permit ip any any)")
