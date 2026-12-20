"""Cisco ASA access-list support in Simulation Lab (2 Dec 2026): read the named, ordered access-lists of an uploaded
ASA configuration; map the engine's filter evidence onto the exact entry (or say it is unverified); remove an exact
entry or insert a narrow entry at a chosen position; and run both through the unchanged candidate pipeline.
The end-to-end fake engine evaluates the access-list in FILE ORDER, so "permit above the deny restores, permit below
leaves it blocked" is really exercised, not assumed."""
import json
from pathlib import Path

import pytest
from pybatfish.datamodel import flow as F

from app.schemas.simulation import CandidateRequest
from app.services import asa_acl
from app.services.batfish_gateway import trace_to_dict
from tests.fakes import step
from tests.package_factory import package_files
from tests.test_analysis_api import FakeBatfish, fake, sign_in_and_upload  # noqa: F401
from tests.test_evidence_preservation import pkt

ASA = """ASA Version 9.1(5)16
hostname fw-asa
!
interface Ethernet0
 nameif inside
 security-level 100
 ip address 10.0.10.1 255.255.255.0
 no shutdown
!
interface Ethernet1
 nameif dmz
 security-level 50
 ip address 10.0.20.1 255.255.255.0
 no shutdown
!
object network DMZ-WEB
 host 10.0.20.20
object network NET_USERS
 subnet 10.0.10.0 255.255.255.0
object-group network OG_USERS
 network-object object NET_USERS
access-list INSIDE-OUT remark users to the DMZ
access-list INSIDE-OUT extended permit tcp object-group OG_USERS any eq 80
access-list OTHER extended permit ip any any
access-list INSIDE-OUT extended deny tcp host 10.0.10.10 object DMZ-WEB eq 443
access-list INSIDE-OUT extended permit tcp object-group OG_USERS any eq 443
access-list INSIDE-OUT extended permit tcp object-group OG_USERS any eq 25
access-group INSIDE-OUT in interface inside
route dmz 10.0.20.0 255.255.255.0 10.0.20.1 1
: end
"""
DENY = "deny tcp host 10.0.10.10 object DMZ-WEB eq 443"


# ------------------------------------------------------------------------------------------------ reading
def test_parse_reads_named_ordered_access_lists_bindings_and_objects():
    p = asa_acl.parse(ASA)
    assert p["platform"] == "asa"
    inside = p["acls"]["INSIDE-OUT"]
    assert [e["body"] for e in inside["entries"]] == ["permit tcp object-group OG_USERS any eq 80", DENY,
                                                      "permit tcp object-group OG_USERS any eq 443",
                                                      "permit tcp object-group OG_USERS any eq 25"]
    assert [e["index"] for e in inside["entries"]] == [1, 2, 3, 4]        # per access-list, remarks not counted
    assert inside["entries"][1]["fields"] == {"action": "deny", "protocol": "tcp", "source": "host 10.0.10.10", "source_port": None,
                                              "destination": "object DMZ-WEB", "destination_port": "eq 443", "flags": [], "trailing": None}
    assert inside["remarks"][0]["text"].startswith("access-list INSIDE-OUT remark")
    assert inside["bindings"] == [{"acl": "INSIDE-OUT", "direction": "in", "nameif": "inside", "interface": "Ethernet0"}]
    assert p["acls"]["OTHER"]["bindings"] == []
    assert p["objects"] == ["DMZ-WEB", "NET_USERS"] and p["object_groups"] == ["OG_USERS"]
    assert asa_acl.parse("version 15.2\nhostname r1\nend\n")["platform"] == "other"


@pytest.mark.parametrize("content, status, index", [
    ("access-list INSIDE-OUT extended deny tcp host 10.0.10.10 object DMZ-WEB eq 443", "verified", 2),
    (DENY, "verified", 2),
    ("extended  deny tcp host 10.0.10.10   object DMZ-WEB eq 443", "verified", 2),   # whitespace / prefix differences
    ("permit tcp object-group OG_USERS any eq 443", "verified", 3),
    ("default", "implicit", None), (None, "implicit", None), ("no-match", "implicit", None),
    ("permit tcp any any eq 443", "no_match", None),
])
def test_engine_line_content_maps_onto_exactly_one_entry_or_not_at_all(content, status, index):
    m = asa_acl.match_entry(asa_acl.parse(ASA), "INSIDE-OUT", content)
    assert m["status"] == status and ((m["entry"] or {}).get("index")) == index


def test_duplicate_text_is_ambiguous_and_an_unknown_filter_is_no_acl():
    dup = ASA.replace("access-group", "access-list INSIDE-OUT extended deny tcp host 10.0.10.10 object DMZ-WEB eq 443\naccess-group")
    assert asa_acl.match_entry(asa_acl.parse(dup), "INSIDE-OUT", DENY)["status"] == "ambiguous"
    assert asa_acl.match_entry(asa_acl.parse(ASA), "NOPE", DENY)["status"] == "no_acl"


# ------------------------------------------------------------------------------------------------ editing
def test_delete_removes_exactly_the_chosen_entry_and_refuses_a_stale_choice():
    new, problems = asa_acl.delete_entry(ASA, "INSIDE-OUT", 2, DENY)
    assert problems == [] and DENY not in new and new.count("access-list INSIDE-OUT extended") == 3
    assert "access-list OTHER extended permit ip any any" in new            # other lists untouched
    assert asa_acl.delete_entry(ASA, "INSIDE-OUT", 2, "deny tcp host 1.2.3.4 any eq 443")[1][0].startswith("Entry 2 of INSIDE-OUT reads")
    assert "no entry 9" in asa_acl.delete_entry(ASA, "INSIDE-OUT", 9)[1][0]
    assert "not in this configuration" in asa_acl.delete_entry(ASA, "NOPE", 1)[1][0]
    assert "not a Cisco ASA" in asa_acl.delete_entry("version 15.2\nhostname r1\nend\n", "X", 1)[1][0]


PERMIT = {"action": "permit", "protocol": "tcp", "source": "host 10.0.10.10", "destination": "object DMZ-WEB", "port": "443"}


def test_insert_before_after_and_end_keep_the_access_lists_order():
    def order(text):
        return [e["body"] for e in asa_acl.parse(text)["acls"]["INSIDE-OUT"]["entries"]]
    new_line = "permit tcp host 10.0.10.10 object DMZ-WEB eq 443"
    before, p1 = asa_acl.insert_entry(ASA, "INSIDE-OUT", "before", 2, PERMIT, DENY)
    after, p2 = asa_acl.insert_entry(ASA, "INSIDE-OUT", "after", 2, PERMIT, DENY)
    end, p3 = asa_acl.insert_entry(ASA, "INSIDE-OUT", "end", None, PERMIT)
    assert p1 == p2 == p3 == []
    assert order(before)[1:3] == [new_line, DENY]
    assert order(after)[1:3] == [DENY, new_line]
    assert order(end)[-1] == new_line
    assert "access-list INSIDE-OUT extended permit tcp host 10.0.10.10 object DMZ-WEB eq 443" in before


def test_insert_preserves_crlf_files():
    crlf = ASA.replace("\n", "\r\n")
    new, problems = asa_acl.insert_entry(crlf, "INSIDE-OUT", "before", 2, PERMIT)
    assert problems == [] and "\r\n" in new and "\n" not in new.replace("\r\n", "")


@pytest.mark.parametrize("spec, acl, message", [
    ({**PERMIT, "source": "any", "destination": "any"}, "INSIDE-OUT", "cannot both be any"),
    ({**PERMIT, "destination": "object DMZ-WEBB"}, "INSIDE-OUT", "does not exist on this device"),
    ({**PERMIT, "port": None}, "INSIDE-OUT", "needs a destination port"),
    ({**PERMIT, "protocol": "icmp", "port": "443"}, "INSIDE-OUT", "only valid with tcp or udp"),
    ({**PERMIT, "port": "99999"}, "INSIDE-OUT", "must be a number"),
    ({**PERMIT, "source": "10.0.10.10"}, "INSIDE-OUT", "not in the supported form"),
    (PERMIT, "OTHER", "not applied with access-group"),
    (PERMIT, "NOPE", "not in this configuration"),
    ({"action": "permit", "protocol": "tcp", "source": "object-group OG_USERS", "destination": "any", "port": "443"}, "INSIDE-OUT", "already contains exactly this entry"),
])
def test_insert_refuses_wide_unknown_or_duplicate_entries(spec, acl, message):
    new, problems = asa_acl.insert_entry(ASA, acl, "before", 1, spec)
    assert new is None and any(message in p for p in problems), problems


def test_the_change_schema_accepts_only_the_three_operations():
    ok = CandidateRequest(change={"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "delete_entry",
                                  "entry_index": 2, "entry_text": DENY})
    assert ok.change.operation == "delete_entry"
    with pytest.raises(ValueError):
        CandidateRequest(change={"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "edit_entry", "entry_index": 2})
    with pytest.raises(ValueError):
        CandidateRequest(change={"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "insert_entry",
                                 "position": "before", "entry_index": 2, "entry": {**PERMIT, "protocol": "gre"}})


# ------------------------------------------------------------------------------------------------ findings
def finding(line_content, lookup_status="verified", filter_name="INSIDE-OUT", node="fw-asa", action="DENIED"):
    rows = [] if line_content == "__none__" else [{"Filter_Name": filter_name, "Action": "DENY", "Line_Content": line_content, "Trace": "x"}]
    return {"type": "no_policy_permits", "node": node, "grouping_key": None, "title": "old", "summary": "old",
            "evidence": {"requirement_codes": ["REQ-HTTPS"], "flow": {"src": "10.0.10.10", "dst": "10.0.20.20", "protocol": "TCP", "port": 443,
                                                                        "src_label": "PC", "dst_label": "WEB"},
                         "decision_point": {"node": node, "input_interface": "Ethernet0", "output_interface": "Ethernet1",
                                            "filter": filter_name, "action": action, "routes": []},
                         "policy": {"policy_id": None, "policy_name": None, "action": "DENY", "evidence": rows,
                                    "lookup": {"status": lookup_status, "filter": filter_name, "line": None if not rows else line_content}}}}


CONFIGS = {"fw-asa": ASA, "r1": "version 15.2\nhostname r1\nend\n"}


NO_LATER_PERMIT = ASA.replace("access-list INSIDE-OUT extended permit tcp object-group OG_USERS any eq 443\n", "")


def test_a_verified_entry_becomes_a_policy_deny_naming_the_exact_entry():
    out = asa_acl.refine_finding(finding(DENY), {**CONFIGS, "fw-asa": NO_LATER_PERMIT})
    assert out["type"] == "policy_deny" and out["evidence"]["policy"]["policy_id"] == "INSIDE-OUT#2"
    entry = out["evidence"]["acl_entry"]
    assert entry["verified"] is True and entry["index"] == 2 and entry["body"] == DENY and entry["bindings"][0]["nameif"] == "inside"
    assert out["summary"] == "REQ-HTTPS: PC → WEB TCP/443 is blocked at FW-ASA by access-list INSIDE-OUT entry 2 (applied in on inside): " + DENY + "."
    assert out["grouping_key"] == "fw-asa:acl:INSIDE-OUT#2"
    assert entry["later_permit"] == {"status": "none", "reason": "no later entry of the access-list permits this flow"}
    assert "acl_order" not in out["evidence"]


# ---- rule order: a later permit that would take the flow
FLOW = {"src": "10.0.10.10", "dst": "10.0.20.20", "protocol": "TCP", "port": 443}


def test_rule_order_finding_when_a_later_permit_matches_the_exact_flow():
    out = asa_acl.refine_finding(finding(DENY), CONFIGS)
    assert out["type"] == "policy_deny" and out["title"] == "Required access blocked by access-list order"
    order = out["evidence"]["acl_order"]
    assert order["verified"] is True and order["deciding"]["index"] == 2 and order["later_permit"] == {
        "index": 3, "body": "permit tcp object-group OG_USERS any eq 443", "action": "permit",
        "how": ["source object-group OG_USERS (10.0.10.0/24 contains 10.0.10.10)", "destination any", "destination port eq 443 matches 443", "protocol tcp"]}
    assert order["deciding"]["how"] == ["source host 10.0.10.10", "destination object DMZ-WEB", "destination port eq 443 matches 443", "protocol tcp"]
    assert order["between"] == [] and order["candidate_repairs"] == ["remove entry 2", "insert a permit for exactly this flow before entry 2",
                                                                      "move entry 3 above entry 2 (affects every flow entry 3 matches)",
                                                                      "change entry 2 to permit (affects every flow entry 2 matches)"]
    assert out["summary"] == ("REQ-HTTPS: PC → WEB TCP/443 is blocked at FW-ASA by access-list INSIDE-OUT entry 2 (applied in on inside): " + DENY + ". "
                              "A later entry, 3: permit tcp object-group OG_USERS any eq 443, also matches this flow and would permit it, but entry 2 "
                              "comes first and the first match decides, so entry 3 is never reached. For this flow both entries match: entry 2 on "
                              "source host 10.0.10.10, destination object DMZ-WEB, destination port eq 443 matches 443, protocol tcp; entry 3 on "
                              "source object-group OG_USERS (10.0.10.0/24 contains 10.0.10.10), destination any, destination port eq 443 matches 443, "
                              "protocol tcp. Candidate repairs in Simulation Lab: remove entry 2, or insert a permit for exactly this flow before it; "
                              "simulate and compare every requirement before and after.")
    assert out["grouping_key"] == "fw-asa:acl-order:INSIDE-OUT#2:3" and out["evidence"]["policy"]["policy_id"] == "INSIDE-OUT#2"
    assert out["evidence"]["acl_entry"]["later_permit"] == {"status": "found"}


@pytest.mark.parametrize("variant, status, reason_part", [
    # the later permit is for another port: no later entry permits this flow → plain explicit-deny finding
    (ASA.replace("OG_USERS any eq 443", "OG_USERS any eq 8443"), "none", "no later entry"),
    # the later permit is for another source: does not contain the flow's source
    (ASA.replace("permit tcp object-group OG_USERS any eq 443", "permit tcp host 10.0.10.99 any eq 443"), "none", "no later entry"),
    # an entry after the deny uses a construct the reader does not model (service object-group) → nothing is claimed
    (ASA.replace("access-list INSIDE-OUT extended permit tcp object-group OG_USERS any eq 443",
                 "access-list INSIDE-OUT extended permit tcp object-group OG_USERS any object-group SVC_WEB"), "not_modelled", "cannot be read statically"),
    # an entry before the deny that the reader would also match contradicts the verified decision → cross-check fails, nothing claimed
    (ASA.replace("access-list INSIDE-OUT extended permit tcp object-group OG_USERS any eq 80",
                 "access-list INSIDE-OUT extended permit ip any any"), "cross_check_failed", "before entry 2"),
])
def test_anything_short_of_a_definite_later_permit_keeps_the_explicit_deny_finding(variant, status, reason_part):
    out = asa_acl.refine_finding(finding(DENY), {**CONFIGS, "fw-asa": variant})
    assert out["type"] == "policy_deny" and out["title"] == "Required access blocked by an access-list entry"
    assert "acl_order" not in out["evidence"]
    assert out["evidence"]["acl_entry"]["later_permit"]["status"] == status
    assert reason_part in out["evidence"]["acl_entry"]["later_permit"]["reason"]


def test_a_later_deny_that_also_matches_is_recorded_between_and_the_search_goes_on():
    variant = ASA.replace("access-list INSIDE-OUT extended permit tcp object-group OG_USERS any eq 443\n",
                          "access-list INSIDE-OUT extended deny tcp object NET_USERS object DMZ-WEB eq 443\n"
                          "access-list INSIDE-OUT extended permit tcp object-group OG_USERS any eq 443\n")
    out = asa_acl.refine_finding(finding(DENY), {**CONFIGS, "fw-asa": variant})
    order = out["evidence"]["acl_order"]
    assert order["later_permit"]["index"] == 4 and order["between"] == [{"index": 3, "body": "deny tcp object NET_USERS object DMZ-WEB eq 443"}]
    assert "Entry 3 between them also matches and denies it." in out["summary"]


def test_static_entry_reading_resolves_objects_groups_ports_and_refuses_what_it_cannot_read():
    nets, groups, services = asa_acl._objects(ASA + "object-group service WEB tcp\n port-object eq 443\n port-object range 8000 8010\n"
                                              "object network FQ\n fqdn example.com\nobject-group network MIXED\n network-object object FQ\n")
    entry = lambda body: asa_acl.parse(f"ASA Version 9.1(5)16\naccess-list X extended {body}\n")["acls"]["X"]["entries"][0]
    m = lambda body, **fl: asa_acl.entry_matches(entry(body), {**FLOW, **fl}, nets, groups, services)[0]
    assert m("permit ip any any") is True and m("permit tcp any any eq 443") is True and m("permit udp any any eq 443") is False
    assert m("permit tcp any any eq https") is True and m("permit tcp any any range 400 500") is True and m("permit tcp any any gt 443") is False
    assert m("permit tcp any any object-group WEB") is True and m("permit tcp any any object-group WEB", port=8005) is True
    assert m("permit tcp any any object-group WEB", port=9000) is False
    assert m("permit udp any any object-group WEB") is False                       # udp entry, tcp flow: a definite non-match
    assert m("permit udp any any object-group WEB", protocol="UDP") is None         # udp flow against a tcp-only service group: not modelled
    assert m("permit tcp object NET_USERS host 10.0.20.20 eq 443") is True and m("permit tcp 10.0.10.0 255.255.255.0 any eq 443") is True
    assert m("permit tcp object FQ any eq 443") is None and m("permit tcp object-group MIXED any eq 443") is None
    assert m("permit tcp any interface dmz eq 443") is None and m("permit tcp any any eq 443 inactive") is False
    assert m("permit icmp any any") is False and m("permit icmp any any", protocol="ICMP", port=None) is True
    assert m("permit icmp any any echo", protocol="ICMP", port=None) is None


@pytest.mark.parametrize("content, lookup_status, reason_part", [
    ("deny tcp host 9.9.9.9 any eq 443", "verified", "matches no entry"),
    (DENY, "legacy", "the lookup was legacy"),
    ("__none__", "no_rows", "did not report which entry decided"),
])
def test_anything_short_of_a_verified_match_is_reported_as_unverified(content, lookup_status, reason_part):
    out = asa_acl.refine_finding(finding(content, lookup_status), CONFIGS)
    assert out["type"] == "no_policy_permits"
    assert out["title"] == "Traffic denied at FW-ASA; deciding ACL entry unverified"
    assert out["evidence"]["acl_entry"]["verified"] is False and reason_part in out["evidence"]["acl_entry"]["reason"]
    assert "Choose the entry manually" in out["summary"]


def test_an_implicit_deny_keeps_no_policy_permits_with_asa_wording():
    out = asa_acl.refine_finding(finding("default"), CONFIGS)
    assert out["type"] == "no_policy_permits" and "implicit deny" in out["summary"]
    assert out["evidence"]["acl_entry"] == {**out["evidence"]["acl_entry"], "verified": False, "status": "implicit"}


def test_non_asa_findings_are_left_alone():
    assert asa_acl.refine_finding(finding(DENY, node="r1"), CONFIGS) is None
    assert asa_acl.refine_finding({**finding(DENY), "type": "missing_route"}, CONFIGS) is None
    fortios = {**finding(DENY)}; fortios["evidence"]["policy"]["policy_id"] = "40"      # a FortiOS verified policy
    assert asa_acl.refine_finding(fortios, CONFIGS) is None
    assert asa_acl.refine_finding(finding(DENY, action="PERMITTED"), CONFIGS) is None


# ------------------------------------------------------------------------------------------------ end to end
class AsaBatfish(FakeBatfish):
    """Evaluates INSIDE-OUT of the LOADED fw-asa.cfg in file order for PC → WEB flows (first match wins, implicit deny),
    reports the deciding line like testFilters does, and answers the exact packet lookup from the same evaluation."""

    def load_snapshot(self, network, snapshot, network_dir):
        super().load_snapshot(network, snapshot, network_dir)
        self.asa = (Path(network_dir) / "configs" / "fw-asa.cfg").read_text()

    def _decide(self, src, dst, port):
        p = asa_acl.parse(self.asa)
        hosts = {"DMZ-WEB": "10.0.20.20"}
        for e in p["acls"]["INSIDE-OUT"]["entries"]:
            f = e["fields"]
            if f is None or f["protocol"] != "tcp":
                continue
            s_ok = f["source"] in ("any", "object-group OG_USERS") or f["source"] == f"host {src}"
            d_ok = f["destination"] == "any" or f["destination"] == f"host {dst}" or hosts.get(f["destination"].split()[-1]) == dst
            if s_ok and d_ok and f["destination_port"] == f"eq {port}":
                return f["action"].upper(), e["text"]
        return "DENY", "default"

    def reachability(self, src, dst, start, protocol, port):
        action, line = self._decide(src, dst, port)
        packet = pkt(src, dst, dport=port, node="pc")
        steps = [F.Step(F.EnterInputIfaceStepDetail("Ethernet0", "default"), "RECEIVED"),
                 F.Step(F.FilterStepDetail("INSIDE-OUT", "INGRESS_FILTER", "Ethernet0", packet), "PERMITTED" if action == "PERMIT" else "DENIED")]
        hops = [F.Hop("pc", [F.Step(F.OriginateStepDetail("default"), "ORIGINATED")])]
        if action == "PERMIT":
            steps.append(F.Step(F.RoutingStepDetail([], None, None, "Ethernet1"), "FORWARDED"))
            steps.append(F.Step(F.ExitOutputIfaceStepDetail("Ethernet1", None), "TRANSMITTED"))
            hops += [F.Hop("fw-asa", steps), F.Hop("web", [F.Step(F.EnterInputIfaceStepDetail("Gi0/0", "default"), "RECEIVED")])]
            return [trace_to_dict(F.Trace("ACCEPTED", hops))]
        hops.append(F.Hop("fw-asa", steps))
        return [trace_to_dict(F.Trace("DENIED_IN", hops))]

    def test_filter_packet(self, node, filter_name, start, packet):
        action, line = self._decide(packet["srcIp"], packet["dstIp"], packet["dstPort"])
        return [{"Node": node, "Filter_Name": filter_name, "Action": action, "Line_Content": line, "Trace": f"Matched line {line}"}]


def asa_package():
    files = package_files()
    files["package/assets.json"]["assets"] = [
        {"id": "pc", "display_name": "PC", "batfish_node": "pc", "config_file": "network/configs/pc.cfg", "interfaces": ["GigabitEthernet0/0"],
         "ip": "10.0.10.10", "prefix_length": 24, "zone": "Users", "role": "host"},
        {"id": "web", "display_name": "WEB", "batfish_node": "web", "config_file": "network/configs/web.cfg", "interfaces": ["GigabitEthernet0/0"],
         "ip": "10.0.20.20", "prefix_length": 24, "zone": "DMZ", "role": "host"},
        {"id": "fw-asa", "display_name": "FW-ASA", "batfish_node": "fw-asa", "config_file": "network/configs/fw-asa.cfg",
         "interfaces": ["Ethernet0", "Ethernet1"], "zone": "Edge", "role": "firewall"}]
    files["package/requirements.json"] = {
        "schema_version": 1, "scopes": {"pc": {"prefix": "10.0.10.10/32"}, "web": {"prefix": "10.0.20.20/32"}},
        "access": [{"id": "REQ-HTTPS", "sources": ["pc"], "destinations": ["web"], "ip_protocols": ["TCP"], "destination_ports": [443], "expected": "allow", "enforced_by": ["fw-asa"]},
                   {"id": "REQ-SMTP", "sources": ["pc"], "destinations": ["web"], "ip_protocols": ["TCP"], "destination_ports": [25], "expected": "allow", "enforced_by": ["fw-asa"]}],
        "services": [], "interfaces": []}
    files["package/network/batfish/layer1_topology.json"] = {"edges": [
        {"node1": {"hostname": "fw-asa", "interfaceName": "Ethernet0"}, "node2": {"hostname": "pc", "interfaceName": "GigabitEthernet0/0"}},
        {"node1": {"hostname": "fw-asa", "interfaceName": "Ethernet1"}, "node2": {"hostname": "web", "interfaceName": "GigabitEthernet0/0"}}]}
    files["package/evidence/services.json"] = {"schema_version": 1, "records": []}
    files["package/evidence/interfaces.json"] = {"schema_version": 1, "records": []}
    for old in ("pc-a", "srv-1", "sw1"):
        files.pop(f"package/network/configs/{old}.cfg")
    files["package/network/configs/pc.cfg"] = "hostname pc\n!\ninterface GigabitEthernet0/0\n ip address 10.0.10.10 255.255.255.0\n!\nend\n"
    files["package/network/configs/web.cfg"] = "hostname web\n!\ninterface GigabitEthernet0/0\n ip address 10.0.20.20 255.255.255.0\n!\nend\n"
    files["package/network/configs/fw-asa.cfg"] = ASA
    return files


def analysed(client, make_user, fake, email="analyst@example.com"):
    fake["bf"] = AsaBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, email, files=asa_package())
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "done", run
    findings = client.get(f"/runs/{run_id}/findings").json()
    return headers, snapshot, run_id, findings


def results(client, run_id):
    return {r["code"]: r["status"] for r in client.get(f"/runs/{run_id}/requirements").json()}


def test_the_analysis_names_the_exact_asa_entry_and_the_form_can_read_the_access_lists(client, make_user, fake):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    assert results(client, run_id) == {"REQ-HTTPS": "fail", "REQ-SMTP": "pass"}
    [f] = [x for x in findings if x["type"] == "policy_deny"]
    assert "access-list INSIDE-OUT entry 2" in f["summary"] and DENY in f["summary"]
    assert f["title"] == "Required access blocked by access-list order" and "entry 3 is never reached" in f["summary"]
    detail = client.get(f"/findings/{f['id']}").json()
    assert detail["supported_changes"] == ["asa_acl"] and detail["evidence"]["acl_entry"]["verified"] is True   # no FortiOS policy edit offered at an ASA
    view = client.get(f"/findings/{f['id']}/devices/fw-asa/acls", headers=headers).json()
    assert view["platform"] == "asa" and view["deciding"]["index"] == 2 and view["deciding"]["acl"] == "INSIDE-OUT"
    inside = next(a for a in view["acls"] if a["name"] == "INSIDE-OUT")
    assert [e["index"] for e in inside["entries"]] == [1, 2, 3, 4] and inside["bindings"] == [{"direction": "in", "nameif": "inside", "interface": "Ethernet0"}]
    assert view["objects"] == ["DMZ-WEB", "NET_USERS"]
    assert client.get(f"/findings/{f['id']}/devices/pc/acls", headers=headers).json()["platform"] == "other"
    assert client.get(f"/findings/{f['id']}/devices/nope/acls", headers=headers).status_code == 404


def simulate(client, headers, finding_id, change):
    candidate = client.post(f"/findings/{finding_id}/candidates", headers=headers, json={"change": change}).json()
    assert candidate["validation"] == "valid", candidate.get("validation_notes")
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{candidate['id']}").json()
    return candidate, view


def test_removing_the_exact_entry_restores_the_requirement_through_the_normal_pipeline(client, make_user, fake):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    candidate, view = simulate(client, headers, f["id"], {"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT",
                                                          "operation": "delete_entry", "entry_index": 2, "entry_text": DENY})
    [changed] = candidate["changed_files"]
    assert changed["file"] == "network/configs/fw-asa.cfg" and f"-access-list INSIDE-OUT extended {DENY}" in changed["diff"]
    assert view["comparison"]["verdict"] == "fix_works" and view["comparison"]["groups"]["fixed"] == ["REQ-HTTPS"]
    assert results(client, view["candidate_run"]["id"]) == {"REQ-HTTPS": "pass", "REQ-SMTP": "pass"}


def test_a_narrow_permit_above_the_deny_restores_https_and_below_leaves_it_blocked(client, make_user, fake):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    base = {"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "insert_entry", "entry_index": 2,
            "entry_text": DENY, "entry": PERMIT}
    above, above_view = simulate(client, headers, f["id"], {**base, "position": "before"})
    assert "+access-list INSIDE-OUT extended permit tcp host 10.0.10.10 object DMZ-WEB eq 443" in above["changed_files"][0]["diff"]
    assert above_view["comparison"]["verdict"] == "fix_works"
    assert results(client, above_view["candidate_run"]["id"]) == {"REQ-HTTPS": "pass", "REQ-SMTP": "pass"}
    below, below_view = simulate(client, headers, f["id"], {**base, "position": "after"})
    assert below_view["comparison"]["verdict"] != "fix_works"
    assert results(client, below_view["candidate_run"]["id"]) == {"REQ-HTTPS": "fail", "REQ-SMTP": "pass"}


def test_invalid_asa_changes_are_rejected_before_any_file_is_written(client, make_user, fake, settings):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    stale = client.post(f"/findings/{f['id']}/candidates", headers=headers, json={"change": {
        "type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "delete_entry", "entry_index": 3, "entry_text": DENY}}).json()
    assert stale["validation"] == "rejected" and "reads" in stale["validation_notes"][0]
    wide = client.post(f"/findings/{f['id']}/candidates", headers=headers, json={"change": {
        "type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "insert_entry", "position": "before", "entry_index": 2,
        "entry": {**PERMIT, "source": "any", "destination": "any"}}}).json()
    assert wide["validation"] == "rejected" and "cannot both be any" in wide["validation_notes"][0]
    not_asa = client.post(f"/findings/{f['id']}/candidates", headers=headers, json={"change": {
        "type": "asa_acl", "device": "pc", "acl": "INSIDE-OUT", "operation": "delete_entry", "entry_index": 1}}).json()
    assert not_asa["validation"] == "rejected" and "not a Cisco ASA" in not_asa["validation_notes"][0]
    assert not (Path(settings.data_dir) / "candidates").exists()


# ------------------------------------------------------------------------------------------------ AI proposals
@pytest.fixture
def llm():
    from app.api.ai import get_llm_factory
    from app.main import app
    from tests.test_ai import FakeLLM
    holder = {"llm": FakeLLM("{}")}
    app.dependency_overrides[get_llm_factory] = lambda: (lambda settings: holder["llm"])
    yield holder


def ai_reply(change, rationale="Tests whether removing the deny entry changes the HTTPS requirement."):
    return json.dumps({"rationale": rationale, "change": change})


def test_ai_proposes_an_asa_change_grounded_in_the_verified_entry_and_it_simulates_like_a_manual_one(client, make_user, fake, llm):
    from tests.test_ai import FakeLLM
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    llm["llm"] = FakeLLM(ai_reply({"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "delete_entry",
                                   "entry_index": 2, "entry_text": DENY}))
    candidate = client.post(f"/findings/{f['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "valid" and candidate["proposed_by"] == "ai"
    prompt = llm["llm"].calls[0]["messages"][-1]["content"]
    assert "DECIDING ENTRY (verified against the uploaded configuration): device fw-asa, access-list INSIDE-OUT entry 2: " + DENY in prompt
    assert "LATER PERMIT (verified statically for this flow): entry 3 of the same access-list, permit tcp object-group OG_USERS any eq 443" in prompt
    assert '"access_lists"' in prompt and "firewall_policy" not in prompt.split("ALLOWED CHANGE TYPES")[1].split("\n")[0]
    assert "ASA Version" not in prompt                                     # never raw config
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["comparison"]["verdict"] == "fix_works" and results(client, view["candidate_run"]["id"]) == {"REQ-HTTPS": "pass", "REQ-SMTP": "pass"}


def test_ai_proposal_that_is_not_about_the_verified_entry_is_refused(client, make_user, fake, llm):
    from tests.test_ai import FakeLLM
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    wrong = ai_reply({"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "insert_entry", "position": "end", "entry": PERMIT})
    llm["llm"] = FakeLLM(wrong, wrong)                                     # the model repeats itself on the retry
    candidate = client.post(f"/findings/{f['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "rejected"
    assert any("must come before the deciding entry 2" in n for n in candidate["validation_notes"])
    assert len(llm["llm"].calls) == 2                                      # one retry with the exact problem, then stored as rejected


def test_without_a_verified_entry_the_ai_is_not_asked_and_the_analyst_is_pointed_to_manual_choice(client, make_user, fake, llm, db_factory):
    from app.models import Finding
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    db = db_factory(); row = db.get(Finding, f["id"])
    ev = dict(row.evidence); ev["acl_entry"] = {**ev["acl_entry"], "verified": False, "index": None, "reason": "the engine's deciding line matches no entry"}
    row.evidence = ev; db.commit()
    candidate = client.post(f"/findings/{f['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "rejected" and llm["llm"].calls == []
    assert candidate["validation_notes"][0].startswith("No AI proposal: traffic is denied at FW-ASA but the deciding access-list entry is unverified")
    assert "Choose the entry manually" in candidate["validation_notes"][0]


def test_plain_wording_of_asa_changes_matches_the_page():
    from app.services.plain import plain_change
    assert plain_change({"type": "asa_acl", "device": "fw-asa-01", "acl": "INSIDE-OUT", "operation": "delete_entry", "entry_index": 2, "entry_text": DENY}) \
        == f"Remove access-list INSIDE-OUT entry 2 on fw-asa-01 ({DENY})"
    assert plain_change({"type": "asa_acl", "device": "fw-asa-01", "acl": "INSIDE-OUT", "operation": "insert_entry", "entry_index": 2, "position": "before",
                         "entry": PERMIT}) == 'Insert "permit tcp host 10.0.10.10 object DMZ-WEB eq 443" before entry 2 of access-list INSIDE-OUT on fw-asa-01'


# ------------------------------------------------------------------------------------------------ request size
def test_the_proposal_request_is_scoped_to_the_findings_devices_and_the_deciding_access_list(client, make_user, fake, llm):
    """GulfTech's AI request hit the service's 7,000-token cap because the vocabulary carried every device. Now it carries
    the deciding hop (and the hops before it) only, the deciding access-list in full, the other lists by name, no service
    records, and the log records the estimate against the configured limit."""
    from tests.test_ai import FakeLLM
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    llm["llm"] = FakeLLM(ai_reply({"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "delete_entry", "entry_index": 2, "entry_text": DENY}))
    candidate = client.post(f"/findings/{f['id']}/candidates/ai", headers=headers).json()
    prompt = llm["llm"].calls[0]["messages"][-1]["content"]
    vocab = json.loads(prompt.split("VOCABULARY (the only names you may use):\n")[1].split("\nALLOWED CHANGE TYPES")[0])
    assert list(vocab["devices"]) == ["fw-asa"]                                   # endpoints never; no unrelated devices
    asa = vocab["devices"]["fw-asa"]
    assert [a["name"] for a in asa["access_lists"]] == ["INSIDE-OUT"] and asa["other_access_lists"] == ["OTHER"]
    assert [e["index"] for e in asa["access_lists"][0]["entries"]] == [1, 2, 3, 4] and asa["objects"] == ["DMZ-WEB", "NET_USERS"]
    assert vocab["service_records"] == []
    assert "DECIDING ENTRY (verified against the uploaded configuration)" in prompt and "REQUIREMENT REQ-HTTPS" in prompt
    assert candidate["ai"]["vocabulary_devices"] == ["fw-asa"] and candidate["ai"]["request_tokens_estimate"] < 2500


def test_a_request_over_the_configured_limit_is_refused_before_the_model_is_called(client, make_user, fake, llm, settings):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    settings.llm_request_token_limit = 1200                                        # smaller than facts + vocabulary + reply
    try:
        response = client.post(f"/findings/{f['id']}/candidates/ai", headers=headers)
    finally:
        settings.llm_request_token_limit = 0
    assert response.status_code == 503 and "allows 1200 per request" in response.json()["detail"]
    assert llm["llm"].calls == []


# ------------------------------------------------------------------------------------------------ move (ASA)
LATER = "permit tcp object-group OG_USERS any eq 443"


def test_move_puts_the_later_permit_above_the_deny_keeping_its_text_and_refuses_stale_or_backward_moves():
    new, problems = asa_acl.move_entry(ASA, "INSIDE-OUT", 3, 2, LATER, DENY)
    assert problems == []
    assert [e["body"] for e in asa_acl.parse(new)["acls"]["INSIDE-OUT"]["entries"]] == ["permit tcp object-group OG_USERS any eq 80", LATER, DENY, "permit tcp object-group OG_USERS any eq 25"]
    assert sorted(new.split("\n")) == sorted(ASA.split("\n"))                              # nothing rewritten, only reordered
    assert "reads" in asa_acl.move_entry(ASA, "INSIDE-OUT", 3, 2, "permit tcp any any eq 443")[1][0]
    assert "reads" in asa_acl.move_entry(ASA, "INSIDE-OUT", 3, 2, LATER, "deny ip any any")[1][0]
    assert "already comes before" in asa_acl.move_entry(ASA, "INSIDE-OUT", 2, 3)[1][0]
    assert "two different entries" in asa_acl.move_entry(ASA, "INSIDE-OUT", 2, 2)[1][0]
    assert "not a Cisco ASA" in asa_acl.move_entry("version 15.2\nhostname r\ninterface E0\n", "X", 2, 1)[1][0]
    ok = CandidateRequest(change={"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "move_entry", "entry_index": 3, "target_index": 2})
    assert ok.change.operation == "move_entry"


def test_moving_the_verified_later_permit_above_the_deny_restores_https_and_the_comparison_shows_what_changed(client, make_user, fake):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    view = client.get(f"/findings/{f['id']}/devices/fw-asa/acls", headers=headers).json()
    assert view["order"]["later_permit"]["index"] == 3 and view["order"]["deciding"]["index"] == 2    # the form preselects the move from this
    candidate, cview = simulate(client, headers, f["id"], {"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "move_entry",
                                                           "entry_index": 3, "entry_text": LATER, "target_index": 2, "target_text": DENY})
    diff = candidate["changed_files"][0]["diff"]
    assert f"+access-list INSIDE-OUT extended {LATER}" in diff and f"-access-list INSIDE-OUT extended {LATER}" in diff and "deny" not in [l for l in diff.splitlines() if l.startswith("-") and "deny" in l and not l.startswith("---")] == []
    assert cview["comparison"]["verdict"] == "fix_works" and cview["comparison"]["groups"]["fixed"] == ["REQ-HTTPS"]
    assert results(client, cview["candidate_run"]["id"]) == {"REQ-HTTPS": "pass", "REQ-SMTP": "pass"}
    stale = client.post(f"/findings/{f['id']}/candidates", headers=headers, json={"change": {"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT",
        "operation": "move_entry", "entry_index": 3, "entry_text": "permit tcp any any eq 443", "target_index": 2}}).json()
    assert stale["validation"] == "rejected" and "reads" in stale["validation_notes"][0]


def test_ai_does_not_propose_moves(client, make_user, fake, llm):
    from tests.test_ai import FakeLLM
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    move = ai_reply({"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "move_entry", "entry_index": 3, "target_index": 2})
    llm["llm"] = FakeLLM(move, move)
    candidate = client.post(f"/findings/{f['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "rejected" and any("move_entry is a manual Simulation Lab operation" in n for n in candidate["validation_notes"])


def test_plain_wording_of_a_move_says_it_affects_every_matching_flow():
    from app.services.plain import plain_change
    text = plain_change({"type": "asa_acl", "device": "fw-asa-01", "acl": "INSIDE-OUT", "operation": "move_entry", "entry_index": 3, "target_index": 2, "entry_text": LATER})
    assert text.startswith(f"Move access-list INSIDE-OUT entry 3 above entry 2 on fw-asa-01 ({LATER})") and "every flow it matches" in text


# ------------------------------------------------------------------------------------------------ change action (ASA)
def test_change_action_keeps_every_other_field_and_shows_the_complete_changed_rule():
    new, problems = asa_acl.set_action(ASA, "INSIDE-OUT", 2, "permit", DENY)
    assert problems == [] and [e["body"] for e in asa_acl.parse(new)["acls"]["INSIDE-OUT"]["entries"]][1] == "permit tcp host 10.0.10.10 object DMZ-WEB eq 443"
    assert asa_acl.changed_rule(ASA, "INSIDE-OUT", 2, "permit") == "access-list INSIDE-OUT extended permit tcp host 10.0.10.10 object DMZ-WEB eq 443"
    assert sum(1 for a, b in zip(ASA.split("\n"), new.split("\n")) if a != b) == 1
    logged = ASA.replace("object DMZ-WEB eq 443\n", "object DMZ-WEB eq 443 log\n", 1)
    assert "permit tcp host 10.0.10.10 object DMZ-WEB eq 443 log" in asa_acl.set_action(logged, "INSIDE-OUT", 2, "permit")[0]
    crlf, _ = asa_acl.set_action(ASA.replace("\n", "\r\n"), "INSIDE-OUT", 2, "permit")
    assert "\r\naccess-list INSIDE-OUT extended permit tcp host 10.0.10.10 object DMZ-WEB eq 443\r\n" in crlf
    assert "already a deny" in asa_acl.set_action(ASA, "INSIDE-OUT", 2, "deny")[1][0]
    assert "reads" in asa_acl.set_action(ASA, "INSIDE-OUT", 2, "permit", "deny tcp any any")[1][0]
    assert "must be permit or deny" in asa_acl.set_action(ASA, "INSIDE-OUT", 2, "drop")[1][0]
    ether = ASA.replace("access-group", "access-list L2 ethertype permit ipx\naccess-group")
    assert "ethertype entry" in asa_acl.set_action(ether, "L2", 1, "deny")[1][0]
    assert "not a Cisco ASA" in asa_acl.set_action("version 15.2\nhostname r\ninterface E0\n", "X", 1, "deny")[1][0]


def test_change_action_through_the_pipeline_and_its_rejections(client, make_user, fake):
    headers, snapshot, run_id, findings = analysed(client, make_user, fake)
    f = next(x for x in findings if x["type"] == "policy_deny")
    candidate, view = simulate(client, headers, f["id"], {"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "set_action",
                                                          "entry_index": 2, "entry_text": DENY, "action": "permit"})
    diff = candidate["changed_files"][0]["diff"]
    assert f"-access-list INSIDE-OUT extended {DENY}" in diff and "+access-list INSIDE-OUT extended permit tcp host 10.0.10.10 object DMZ-WEB eq 443" in diff
    assert view["comparison"]["verdict"] == "fix_works" and results(client, view["candidate_run"]["id"]) == {"REQ-HTTPS": "pass", "REQ-SMTP": "pass"}
    for change, message in [({"entry_index": 2, "entry_text": DENY, "action": "deny"}, "already a deny"),
                            ({"entry_index": 2, "entry_text": "deny tcp any any eq 443", "action": "permit"}, "reads"),
                            ({"entry_index": 2, "action": None}, "Choose the entry and the new action")]:
        rejected = client.post(f"/findings/{f['id']}/candidates", headers=headers, json={"change": {"type": "asa_acl", "device": "fw-asa", "acl": "INSIDE-OUT", "operation": "set_action", **change}}).json()
        assert rejected["validation"] == "rejected" and message in rejected["validation_notes"][0], rejected["validation_notes"]


def test_plain_wording_of_an_action_change():
    from app.services.plain import plain_change
    assert plain_change({"type": "asa_acl", "device": "fw-asa-01", "acl": "INSIDE-OUT", "operation": "set_action", "entry_index": 2, "entry_text": DENY, "action": "permit"}) \
        == f"Change access-list INSIDE-OUT entry 2 on fw-asa-01 to permit: '{DENY}' becomes 'permit tcp host 10.0.10.10 object DMZ-WEB eq 443' — every other field of the entry is kept"
