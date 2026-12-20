"""Phase 3 — static checks for masked faults. Renamed devices, different subnets, VLANs and policy IDs throughout."""
import pytest

from app.models import AnalysisRun
from app.services.issues import VersionView, confirm, issue_key
from app.services.masked import FortiPolicies, evaluate_policy_order, merge_vlan_findings, policy_order_concerns, vlan_path_gaps
from app.models import Finding
from app.services.network_facts import NetworkFacts
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_issues_api import TWO_SHUT, finding, start
from tests.test_simulation_api import FileAwareBatfish
from tests.test_twin import simulated

FW = """config system interface
    edit "port3"
        set ip 172.30.9.6 255.255.255.252
    next
    edit "v314"
        set ip 192.168.214.1 255.255.255.0
        set interface "port3"
        set vlanid 314
    next
    edit "v909"
        set ip 192.168.9.1 255.255.255.0
        set interface "port3"
        set vlanid 909
    next
end
config firewall address
    edit "APP-NET"
        set subnet 192.168.214.0 255.255.255.0
    next
    edit "DB-HOST"
        set subnet 192.168.9.20 255.255.255.255
    next
    edit "LAB-RANGE"
        set type iprange
        set start-ip 192.168.9.10
        set end-ip 192.168.9.30
    next
    edit "CLOUD"
        set type fqdn
        set fqdn "db.example.test"
    next
end
config firewall addrgrp
    edit "DB-GROUP"
        set member "DB-HOST" "LAB-RANGE"
    next
end
config firewall service custom
    edit "SQL-LAB"
        set tcp-portrange 1433
    next
    edit "WEB-RANGE"
        set tcp-portrange 8000-8010
    next
end
config firewall policy
    edit 77
        set name "lab-allow-sql"
        set srcintf "v314"
        set dstintf "v909"
        set srcaddr "APP-NET"
        set dstaddr "DB-GROUP"
        set action accept
        set schedule "always"
        set service "SQL-LAB"
    next
    edit 78
        set name "lab-block-all"
        set srcintf "v314"
        set dstintf "v909"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set schedule "always"
        set service "ALL"
    next
    edit 79
        set name "disabled-web"
        set status disable
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "WEB-RANGE"
    next
end
"""
SQL = {"src": "192.168.214.10", "dst": "192.168.9.20", "protocol": "tcp", "port": 1433, "start": "app-node"}


# ---------------------------------------------------------------- A. policy order
# Policy 78 as a SPECIFIC later deny (the DB group, SQL only): a stated intent to block this very flow that policy 77 masks.
SPECIFIC_DENY = FW.replace('    edit 78\n        set name "lab-block-all"\n        set srcintf "v314"\n        set dstintf "v909"\n        set srcaddr "all"\n        set dstaddr "all"\n        set action deny\n        set schedule "always"\n        set service "ALL"',
                           '    edit 78\n        set name "lab-block-sql"\n        set srcintf "v314"\n        set dstintf "v909"\n        set srcaddr "all"\n        set dstaddr "DB-GROUP"\n        set action deny\n        set schedule "always"\n        set service "SQL-LAB"')
assert SPECIFIC_DENY != FW


def test_a_later_contradicting_policy_is_a_concern_but_never_a_proof():
    FW = SPECIFIC_DENY   # noqa: N806 — the catch-all form of 78 is the ordinary rule order, see the next test
    ev = evaluate_policy_order(FW, SQL, "v314", "v909", "allow")
    assert ev["state"] == "determined" and ev["effective"] == "77" and ev["effective_action"] == "accept"
    assert [m["id"] for m in ev["matched"]] == ["77", "78"]                        # 79 is disabled: skipped
    assert [l["id"] for l in ev["later"]] == ["78"]
    fw_configs = {"core-fw-2": FW}
    results = {"REQ-12": {"flows": [{**SQL, "dst_label": "DB-NODE", "traces": [{"hops": [{"node": "core-fw-2", "steps": [
        {"action": "RECEIVED", "input_interface": "v314", "output_interface": None}, {"action": "FORWARDED", "input_interface": None, "output_interface": "v909"}]}]}]}]}}
    diag = {}
    [c] = policy_order_concerns(fw_configs, results, {"REQ-12": "allow"}, lambda flow, trace, node: "77", lambda f: "APP-NODE → DB-NODE TCP/1433", diag)
    assert c["type"] == "policy_order_concern" and c["node"] == "core-fw-2"
    assert c["evidence"]["policy_order"]["cross_check"] == "agrees" and "confirmed by the analysis" in c["summary"]
    assert "could take effect — unless another matching policy comes first" in c["summary"]     # conditional, never definite
    assert "its action agrees with the requirement" in c["summary"]
    assert diag == {"evaluated": 1, "not_determined": [], "unverified": 0, "skipped": []}
    assert c["evidence"]["policy_order"]["later_policy"] == "78" and c["evidence"]["requirement_codes"] == ["REQ-12"]
    assert "not a proven outcome" in c["summary"] and "If policy 77 were narrowed or removed" in c["summary"]
    key, subject = issue_key(c)
    assert key == "policy_order|core-fw-2|77|78|allow" and subject["flows"][0]["in_iface"] == "v314"


def test_a_later_catch_all_deny_is_the_ordinary_rule_order_not_a_concern():
    """Review of 2 Dec: a specific accept followed by a deny of all / all / every service is how every policy list ends
    anyway (the explicit form of the implicit deny). It says nothing about this flow, so it is recorded, not reported."""
    ev = evaluate_policy_order(FW, SQL, "v314", "v909", "allow")
    assert ev["state"] == "determined" and ev["effective"] == "77" and [m["id"] for m in ev["matched"]] == ["77", "78"]
    assert ev["later"] == [] and ev["catch_all_denies"] == ["78"] and ev["matched"][1]["catch_all"] is True
    assert "ordinary catch-all deny" in ev["note"] and "not a configuration concern" in ev["note"]
    results = {"REQ-12": {"flows": [{**SQL, "dst_label": "DB-NODE", "traces": [{"hops": [{"node": "core-fw-2", "steps": [
        {"action": "RECEIVED", "input_interface": "v314", "output_interface": None}, {"action": "FORWARDED", "input_interface": None, "output_interface": "v909"}]}]}]}]}}
    diag = {}
    assert policy_order_concerns({"core-fw-2": FW}, results, {"REQ-12": "allow"}, lambda f, t, n: "77", lambda f: "x", diag) == []
    assert diag["evaluated"] == 1 and diag["not_determined"] == []
    # narrower than catch-all in ANY dimension keeps the concern: a specific service, or a specific address
    svc = FW.replace('set action deny\n        set schedule "always"\n        set service "ALL"', 'set action deny\n        set schedule "always"\n        set service "SQL-LAB"')
    assert [l["id"] for l in evaluate_policy_order(svc, SQL, "v314", "v909", "allow")["later"]] == ["78"]
    assert [l["id"] for l in evaluate_policy_order(SPECIFIC_DENY, SQL, "v314", "v909", "allow")["later"]] == ["78"]
    # a custom service defined like ALL (protocol IP, number 0) is a catch-all too; an any/any interface pair as well
    custom = FW.replace('config firewall service custom\n', 'config firewall service custom\n    edit "EVERYTHING"\n        set protocol IP\n        set protocol-number 0\n    next\n') \
               .replace('set action deny\n        set schedule "always"\n        set service "ALL"', 'set action deny\n        set schedule "always"\n        set service "EVERYTHING"')
    assert evaluate_policy_order(custom, SQL, "v314", "v909", "allow")["catch_all_denies"] == ["78"]
    anyany = FW.replace('    edit 78\n        set name "lab-block-all"\n        set srcintf "v314"\n        set dstintf "v909"', '    edit 78\n        set name "lab-block-all"\n        set srcintf "any"\n        set dstintf "any"')
    assert evaluate_policy_order(anyany, SQL, "v314", "v909", "allow")["catch_all_denies"] == ["78"]
    # the exception is one-directional: a later catch-all ACCEPT under an expected deny is still the other concern
    swapped = FW.replace("set action accept\n        set schedule \"always\"\n        set service \"SQL-LAB\"", "set action deny\n        set schedule \"always\"\n        set service \"SQL-LAB\"") \
                .replace("set action deny\n        set schedule \"always\"\n        set service \"ALL\"", "set action accept\n        set schedule \"always\"\n        set service \"ALL\"")
    ev2 = evaluate_policy_order(swapped, SQL, "v314", "v909", "deny")
    assert [l["id"] for l in ev2["later"]] == ["78"] and ev2["catch_all_denies"] == []


def test_expected_deny_with_a_later_accept_is_the_other_concern():
    swapped = FW.replace("set action accept\n        set schedule \"always\"\n        set service \"SQL-LAB\"", "set action deny\n        set schedule \"always\"\n        set service \"SQL-LAB\"")
    swapped = swapped.replace("set name \"lab-block-all\"", "set name \"lab-block-all\"").replace("set action deny\n        set schedule \"always\"\n        set service \"ALL\"", "set action accept\n        set schedule \"always\"\n        set service \"ALL\"")
    ev = evaluate_policy_order(swapped, SQL, "v314", "v909", "deny")
    assert ev["effective"] == "77" and [l["id"] for l in ev["later"]] == ["78"]
    assert evaluate_policy_order(swapped, SQL, "v314", "v909", "allow")["later"] == []       # no contradiction for "allow"


@pytest.mark.parametrize("mutation", [
    'set dstaddr "DB-GROUP"\n        set action accept\n        set schedule "always"\n        set service "SQL-LAB"\n    next\n    edit 78',   # marker only
])
def test_unsupported_constructs_before_the_effective_policy_mean_not_determined(mutation):
    early_fqdn = FW.replace('config firewall policy\n    edit 77', 'config firewall policy\n    edit 5\n        set srcintf "v314"\n        set dstintf "v909"\n        set srcaddr "all"\n        set dstaddr "CLOUD"\n        set action deny\n        set schedule "always"\n        set service "ALL"\n    next\n    edit 77')
    ev = evaluate_policy_order(early_fqdn, SQL, "v314", "v909", "allow")
    assert ev["state"] == "not_determined" and "Policy 5 could not be evaluated" in ev["note"] and ev["later"] == []
    not_always = FW.replace('edit 77\n        set name "lab-allow-sql"', 'edit 77\n        set name "lab-allow-sql"\n        set users "alice"')
    assert evaluate_policy_order(not_always, SQL, "v314", "v909", "allow")["state"] == "not_determined"
    # an unsupported policy AFTER the effective one does not block the evaluation but is noted
    late_fqdn = FW.replace('    edit 79', '    edit 70\n        set srcintf "v314"\n        set dstintf "v909"\n        set srcaddr "CLOUD"\n        set dstaddr "all"\n        set action deny\n        set schedule "always"\n        set service "ALL"\n    next\n    edit 79')
    ev = evaluate_policy_order(late_fqdn, SQL, "v314", "v909", "allow")
    assert ev["state"] == "determined" and "Policy 70" in ev["note"]
    assert mutation  # (the parameter only documents the shape of the mutations above)


def test_a_mismatch_with_the_analysis_decision_means_not_determined():
    ev = evaluate_policy_order(FW, SQL, "v314", "v909", "allow", decided_policy="99")
    assert ev["state"] == "not_determined" and "policy 99" in ev["note"]
    assert evaluate_policy_order(FW, SQL, "v314", "v909", "allow", decided_policy="77")["state"] == "determined"


def test_matching_details_interfaces_addresses_groups_ranges_and_services():
    m = FortiPolicies(FW)
    p77 = dict(m.policies)["77"]
    assert m.matches(p77, SQL, "v314", "v909") is True
    assert m.matches(p77, SQL, "v909", "v314") is False                               # wrong interfaces
    assert m.matches(p77, {**SQL, "dst": "192.168.9.99"}, "v314", "v909") is False     # outside the group's range
    assert m.matches(p77, {**SQL, "port": 1434}, "v314", "v909") is False             # port outside the service
    assert m.matches(p77, {**SQL, "protocol": "udp"}, "v314", "v909") is False
    assert m.matches(dict(m.policies)["78"], {**SQL, "port": 5}, "v314", "v909") is True   # ALL
    assert m.matches({**p77, "srcintf": ["DMZ-ZONE"]}, SQL, "v314", "v909") is None   # a zone: not modelled
    assert m.matches({**p77, "dstaddr": ["CLOUD"]}, SQL, "v314", "v909") is None      # fqdn: not modelled
    assert m.matches({**p77, "service": ["MYSTERY"]}, SQL, "v314", "v909") is None    # unknown service
    assert m.service("WEB-RANGE") == [("tcp", set(range(8000, 8011)))]


def test_source_port_and_other_service_constraints_are_never_assumed_to_match():
    narrow_src = FW.replace("set tcp-portrange 1433\n", "set tcp-portrange 1433:1-10\n")
    ev = evaluate_policy_order(narrow_src, SQL, "v314", "v909", "allow")
    assert ev["state"] == "not_determined" and "Policy 77" in ev["note"]           # no source-port evidence in a tested flow
    full_src = FW.replace("set tcp-portrange 1433\n", "set tcp-portrange 1433:1-65535\n")
    assert evaluate_policy_order(full_src, SQL, "v314", "v909", "allow")["state"] == "determined"
    with_iprange = FW.replace("set tcp-portrange 1433\n", "set tcp-portrange 1433\n        set iprange 10.0.0.0-10.0.0.9\n")
    assert evaluate_policy_order(with_iprange, SQL, "v314", "v909", "allow")["state"] == "not_determined"


def test_without_a_per_flow_decision_the_static_match_is_reported_as_unverified():
    results = {"REQ-12": {"flows": [{**SQL, "dst_label": "DB-NODE", "traces": [{"hops": [{"node": "core-fw-2", "steps": [
        {"action": "RECEIVED", "input_interface": "v314", "output_interface": None}, {"action": "FORWARDED", "input_interface": None, "output_interface": "v909"}]}]}]}]}}
    diag = {}
    [c] = policy_order_concerns({"core-fw-2": SPECIFIC_DENY}, results, {"REQ-12": "allow"}, lambda flow, trace, node: None, lambda f: "x", diag)
    assert c["evidence"]["policy_order"]["cross_check"] == "unavailable" and "unverified" in c["summary"] and diag["unverified"] == 1
    # a Cisco firewall is skipped, and the skip is recorded rather than silently returning nothing
    diag = {}
    assert policy_order_concerns({"core-fw-2": "hostname X\n!\nend\n"}, results, {"REQ-12": "allow"}, None, lambda f: "x", diag) == []
    assert diag["skipped"] == ["core-fw-2"] and diag["evaluated"] == 0


# ---------------------------------------------------------------- B. VLAN path
def row(node, iface, **extra):
    return {"Interface": f"{node}[{iface}]", "Admin_Up": True, "Active": True, **extra}


def facts_with(trunk1_allowed="10,20", gateway_kind="subinterface", access_up=True, parallel=False, gateway_net="192.168.214.1/24",
               dist_in_mode="TRUNK", long_route=0):
    rows = [row("app-node", "eth0"),
            row("acc-sw-b", "Gi0/7", Switchport_Mode="ACCESS", Access_VLAN=314, Admin_Up=access_up, Active=access_up),
            row("acc-sw-b", "Gi0/48", Switchport_Mode="TRUNK", Allowed_VLANs=trunk1_allowed),
            row("dist-sw", "Gi1/1", Switchport_Mode=dist_in_mode, Allowed_VLANs="10,20,314" if dist_in_mode == "TRUNK" else None,
                **({"Access_VLAN": 909} if dist_in_mode == "ACCESS" else {})),
            row("dist-sw", "Gi1/24", Switchport_Mode="TRUNK", Allowed_VLANs="10,20,314,909")]
    if parallel:
        rows += [row("acc-sw-b", "Gi0/49", Switchport_Mode="TRUNK", Allowed_VLANs="10,20,314"), row("dist-sw", "Gi1/2", Switchport_Mode="TRUNK", Allowed_VLANs="10,20,314")]
    if gateway_kind == "subinterface":
        rows += [row("core-fw-2", "port3"), row("core-fw-2", "v314", Encapsulation_VLAN=314, Primary_Address=gateway_net)]
    elif gateway_kind == "svi":
        rows += [row("dist-sw", "Vlan314", Primary_Address=gateway_net)]
    edges = [{"node1": {"hostname": "app-node", "interfaceName": "eth0"}, "node2": {"hostname": "acc-sw-b", "interfaceName": "Gi0/7"}},
             {"node1": {"hostname": "acc-sw-b", "interfaceName": "Gi0/48"}, "node2": {"hostname": "dist-sw", "interfaceName": "Gi1/1"}},
             {"node1": {"hostname": "dist-sw", "interfaceName": "Gi1/24"}, "node2": {"hostname": "core-fw-2", "interfaceName": "port3"}}]
    if parallel:
        edges.append({"node1": {"hostname": "acc-sw-b", "interfaceName": "Gi0/49"}, "node2": {"hostname": "dist-sw", "interfaceName": "Gi1/2"}})
    # an alternative trunk route through `long_route` extra switches to the same gateway, beyond the search limit
    if long_route:
        chain = [f"mid-{k}" for k in range(1, long_route + 1)]
        prev, prev_if = "acc-sw-b", "Gi0/50"
        rows.append(row("acc-sw-b", "Gi0/50", Switchport_Mode="TRUNK", Allowed_VLANs="10,20,314"))
        for sw in chain:
            rows += [row(sw, "Gi0/1", Switchport_Mode="TRUNK", Allowed_VLANs="10,20,314"), row(sw, "Gi0/2", Switchport_Mode="TRUNK", Allowed_VLANs="10,20,314")]
            edges.append({"node1": {"hostname": prev, "interfaceName": prev_if}, "node2": {"hostname": sw, "interfaceName": "Gi0/1"}})
            prev, prev_if = sw, "Gi0/2"
        rows.append(row("core-fw-2", "port4"))
        edges.append({"node1": {"hostname": prev, "interfaceName": prev_if}, "node2": {"hostname": "core-fw-2", "interfaceName": "port4"}})
    assets = [{"id": "app-node", "display_name": "APP-NODE", "ip": "192.168.214.10", "batfish_node": "app-node", "interfaces": ["eth0"]}]
    return NetworkFacts(rows, [], [], edges, assets), assets


def test_the_static_vlan_check_finds_the_gap_even_while_the_access_port_is_shut():
    facts, assets = facts_with(access_up=False)                                       # the shutdown still exists
    [g] = vlan_path_gaps(facts, assets, {"REQ-12": {"flows": [{"src": "192.168.214.10", "dst": "192.168.9.20"}]}})
    assert g["type"] == "missing_vlan" and g["evidence"]["sources"] == ["static VLAN-path check"]
    m = g["evidence"]["missing_vlan"]
    assert m["vlan"] == 314 and m["gateway"] == "core-fw-2" and m["gateway_interface"] == "v314"
    assert m["trunks"]["acc-sw-b Gi0/48"] == "10,20" and "dist-sw Gi1/1" in m["trunks"]
    assert m["hosts"][0]["label"] == "APP-NODE" and g["evidence"]["requirement_codes"] == ["REQ-12"]
    assert "not a proven outcome" in g["summary"] and "traffic may currently stop earlier" in g["summary"]
    key, _ = issue_key(g)
    assert key.startswith("vlan|acc-sw-b|") and key.endswith("|314")                  # a key of its own, apart from the shutdown


def test_no_gap_when_every_trunk_end_allows_the_vlan_and_gateways_are_checked_by_role():
    facts, assets = facts_with(trunk1_allowed="10,20,314")
    assert vlan_path_gaps(facts, assets, {}) == []
    facts, assets = facts_with(gateway_kind="svi", trunk1_allowed="10,20")              # an SVI is a valid gateway too
    [g] = vlan_path_gaps(facts, assets, {})
    assert g["evidence"]["missing_vlan"]["gateway_interface"] == "Vlan314"
    facts, assets = facts_with(gateway_kind="none")                                     # no termination found: not determined
    diag = {}
    assert vlan_path_gaps(facts, assets, {}, diag) == [] and diag["not_determined"][0]["reason"].startswith("no device terminating")


def test_unknown_allowed_vlans_are_not_a_gap_but_an_explicit_empty_list_is():
    facts, assets = facts_with(trunk1_allowed=None)
    diag = {}
    assert vlan_path_gaps(facts, assets, {}, diag) == []
    assert "allowed VLANs unknown on acc-sw-b Gi0/48" in diag["not_determined"][0]["reason"]
    facts, assets = facts_with(trunk1_allowed="")                                      # explicitly none
    [g] = vlan_path_gaps(facts, assets, {})
    assert "acc-sw-b Gi0/48 allows none" in g["summary"]


def test_parallel_trunk_paths_are_ambiguous_not_a_gap():
    facts, assets = facts_with(parallel=True)
    diag = {}
    assert vlan_path_gaps(facts, assets, {}, diag) == []
    assert "2 trunk paths lead to a gateway" in diag["not_determined"][0]["reason"]


def test_the_gateway_must_terminate_the_vlan_for_the_hosts_own_network():
    facts, assets = facts_with(gateway_net="10.77.0.1/24")                             # right VLAN id, wrong subnet
    diag = {}
    assert vlan_path_gaps(facts, assets, {}, diag) == [] and "no device terminating" in diag["not_determined"][0]["reason"]
    facts, assets = facts_with()
    [g] = vlan_path_gaps(facts, assets, {})
    assert g["evidence"]["missing_vlan"]["gateway_parent_verified"] is False            # a named subinterface: parent not provable


def test_one_alert_per_vlan_gap_with_both_sources():
    facts, assets = facts_with()
    [static] = vlan_path_gaps(facts, assets, {})
    diagnosis = {"type": "missing_vlan", "node": "acc-sw-b", "grouping_key": "acc-sw-b:trunk-vlan:314", "title": "t", "summary": "fails",
                 "evidence": {"requirement_codes": ["REQ-12"], "missing_vlan": {"vlan": 314, "gateway": "core-fw-2", "gateway_interface": "v314",
                                                                              "switch_port": ["acc-sw-b", "Gi0/7"], "trunks": static["evidence"]["missing_vlan"]["trunks"]}}}
    merged = merge_vlan_findings([diagnosis], [static])
    assert len(merged) == 1 and merged[0]["evidence"]["sources"] == ["static VLAN-path check", "traffic diagnosis"]
    assert merged[0]["evidence"]["missing_vlan"]["hosts"] and "same gap" in merged[0]["summary"]
    other = {**static, "evidence": {**static["evidence"], "missing_vlan": {**static["evidence"]["missing_vlan"], "vlan": 909}}}
    assert len(merge_vlan_findings([diagnosis], [other])) == 2                           # a different gap stays separate


# ---------------------------------------------------------------- C. W2 closure rules
def view_with(config: str | None, interfaces=None):
    def config_for(_node):
        return ("configs/x.cfg", config) if config is not None else (None, None)
    return VersionView(number=1, version_id=1, candidate_id=None, run_id=1, findings=[], results={}, interfaces=interfaces,
                       file_status=[{"File_Name": "configs/x.cfg", "Status": "PASSED"}], config_for=config_for)


def test_policy_order_concern_closes_only_after_a_supported_reevaluation():
    subject = {"device": "core-fw-2", "effective": "77", "later": "78", "expected": "allow",
               "flows": [{**SQL, "in_iface": "v314", "out_iface": "v909", "text": "APP-NODE → DB-NODE TCP/1433"}]}
    gone = FW.replace('    edit 78\n', '    edit 78\n        set status disable\n')
    state, evidence = confirm("policy_order_concern", subject, view_with(gone))
    assert state == "closed" and "policy 78 is disabled or a definite non-match" in evidence[0]
    assert confirm("policy_order_concern", subject, view_with(FW))[0] == "not_confirmed"              # still there
    unsupported = FW.replace('edit 77\n        set name "lab-allow-sql"', 'edit 77\n        set name "lab-allow-sql"\n        set users "alice"')
    state, evidence = confirm("policy_order_concern", subject, view_with(unsupported))
    assert state == "not_confirmed" and "not possible" in evidence[0]
    assert confirm("policy_order_concern", subject, view_with(None))[0] == "not_confirmed"            # unreadable
    mystery = FW.replace('set service "ALL"', 'set service "MYSTERY"')                              # later policy now unsupported
    state, evidence = confirm("policy_order_concern", subject, view_with(mystery))
    assert state == "not_confirmed" and "Policy 78 could not be evaluated statically" in evidence[0]


def test_vlan_closure_confirms_the_gateway_and_access_port_too():
    facts, assets = facts_with()
    [g] = vlan_path_gaps(facts, assets, {})
    _, subject = issue_key(g)
    ok_rows = [{"node": "acc-sw-b", "interface": "Gi0/48", "switchport_mode": "TRUNK", "allowed_vlans": "10,20,314", "admin_up": True},
               {"node": "dist-sw", "interface": "Gi1/1", "switchport_mode": "TRUNK", "allowed_vlans": "10,20,314", "admin_up": True},
               {"node": "dist-sw", "interface": "Gi1/24", "switchport_mode": "TRUNK", "allowed_vlans": "10,20,314,909", "admin_up": True},
               {"node": "acc-sw-b", "interface": "Gi0/7", "switchport_mode": "ACCESS", "access_vlan": 314, "admin_up": True},
               {"node": "core-fw-2", "interface": "v314", "encapsulation_vlan": 314, "primary_address": "192.168.214.1/24", "admin_up": True}]
    cfg = ("hostname X\ninterface Gi0/48\n switchport mode trunk\n switchport trunk allowed vlan 10,20,314\n!\n"
           "interface Gi1/1\n switchport mode trunk\n switchport trunk allowed vlan 10,20,314\n!\n"
           "interface Gi1/24\n switchport mode trunk\n switchport trunk allowed vlan 10,20,314,909\n!\nend\n")
    state, evidence = confirm("missing_vlan", subject, view_with(cfg, ok_rows))
    assert state == "closed" and any("still terminates VLAN 314" in e for e in evidence) and any("still in VLAN 314" in e for e in evidence)
    moved = [r if r["interface"] != "v314" else {**r, "encapsulation_vlan": 909} for r in ok_rows]
    state, evidence = confirm("missing_vlan", subject, view_with(cfg, moved))
    assert state == "not_confirmed" and "no longer terminates VLAN 314" in evidence[0]


# ---------------------------------------------------------------- D. integration: every analysis runs the checks
def test_runs_record_diagnostics_and_a_static_concern_is_not_revealed_against_a_pre_phase3_base(client, make_user, fake, db_factory):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    run_json = client.get(f"/runs/{run0}").json()
    assert set(run_json["static_checks"]) == {"policy_order", "vlan_path", "policy_order_block", "asa_acl"}   # diagnostics are exposed, never silent
    assert run_json["static_checks"]["vlan_path"]["checked"] >= 0 and "not_determined" in run_json["static_checks"]["policy_order"]
    from tests.test_issues_api import no_shut
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    with db_factory() as db:
        base = db.get(AnalysisRun, run0)
        base.config_facts = {"interfaces": base.config_facts["interfaces"]}             # a base analysed before Phase 3
        cand_run = db.scalar(__import__("sqlalchemy").select(AnalysisRun).where(AnalysisRun.candidate_id == cid, AnalysisRun.status == "done"))
        db.add(Finding(run_id=cand_run.id, type="missing_vlan", title="VLAN 77 missing from trunk (static check)", summary="static", asset_id=None,
                       grouping_key="sw1:trunk-vlan:77", review_status="open",
                       evidence={"requirement_codes": [], "sources": ["static VLAN-path check"],
                                 "missing_vlan": {"vlan": 77, "gateway": "fw1", "gateway_interface": "v77", "switch_port": ["sw1", "GigabitEthernet0/1"],
                                                  "trunks": {"sw1 GigabitEthernet0/9": "10,20"}, "hosts": [{"ip": "10.0.10.10"}]}}))
        db.commit()
    sim = client.get(f"/candidates/{cid}/issues").json()
    vlan = next(i for i in sim["issues"] if i["type"] == "missing_vlan" and "77" in i["key"])
    assert vlan["status"] == "open" and vlan.get("revealed_by_simulation") is False and vlan["revealed_in"] is None
    assert "not run on the base analysis" in vlan["note"]
    assert any("Static checks were not part of run" in n for n in sim["history_notes"])



def test_an_access_port_in_the_middle_of_the_path_is_unsupported_not_a_gap():
    facts, assets = facts_with(dist_in_mode="ACCESS")                                  # dist-sw Gi1/1 is an access port in VLAN 909
    diag = {}
    assert vlan_path_gaps(facts, assets, {}, diag) == []
    reason = diag["not_determined"][0]["reason"]
    assert "dist-sw Gi1/1 is access (access VLAN 909)" in reason and "both ends of an intermediate switch link must be trunks" in reason


def test_a_truncated_search_never_claims_the_only_path():
    facts, assets = facts_with(long_route=8)                                           # a second route, 9 hops, beyond the limit
    diag = {}
    assert vlan_path_gaps(facts, assets, {}, diag) == []
    assert "uniqueness is not established" in diag["not_determined"][0]["reason"]
    facts, assets = facts_with(long_route=3)                                           # the same alternative, within the limit → 2 paths
    diag = {}
    assert vlan_path_gaps(facts, assets, {}, diag) == [] and "2 trunk paths" in diag["not_determined"][0]["reason"]



# ---------------------------------------------------------------- review: the real "ALL" service shape, and policy grouping
def test_a_protocol_ip_service_with_number_zero_means_every_protocol_whatever_its_name():
    cfg = SPECIFIC_DENY.replace('config firewall service custom\n', 'config firewall service custom\n    edit "EVERYTHING-LAB"\n        set protocol IP\n        set protocol-number 0\n    next\n    edit "GRE-ONLY"\n        set protocol IP\n        set protocol-number 47\n    next\n    edit "TCP-ANY"\n        set protocol IP\n        set protocol-number 6\n    next\n')
    m = FortiPolicies(cfg)
    assert m.service("EVERYTHING-LAB") == [("any", None)]                             # not by name: by its definition
    assert m.service("TCP-ANY") == [("tcp", None)] and m.service("GRE-ONLY") is None  # GRE cannot be compared with a TCP/UDP flow
    broad_first = cfg.replace('    edit 77\n', '    edit 5\n        set name "broad"\n        set srcintf "v314"\n        set dstintf "v909"\n        set srcaddr "all"\n        set dstaddr "all"\n        set action accept\n        set schedule "always"\n        set service "EVERYTHING-LAB"\n    next\n    edit 77\n')
    ev = evaluate_policy_order(broad_first, SQL, "v314", "v909", "allow")
    assert ev["state"] == "determined" and ev["effective"] == "5" and [l["id"] for l in ev["later"]] == ["78"]   # the later SPECIFIC deny is masked by 5
    assert [m["id"] for m in ev["matched"]] == ["5", "77", "78"]


def test_rows_group_issues_about_the_same_verified_policy_and_count_once(client, make_user, fake):
    from app.services.issues import group_rows, counts
    issues = [
        {"key": "forbidden|edge-fw-3|12", "type": "excess_access", "status": "open", "title": "Forbidden access allowed", "device": "EDGE-FW-3",
         "requirement_codes": ["REQ-7", "REQ-16"], "policy": {"device": "edge-fw-3", "policy_id": "12"}},
        {"key": "broad|edge-fw-3|policy:12", "type": "broad_rule", "status": "not_confirmed", "title": "Rule allows everything", "device": "EDGE-FW-3",
         "requirement_codes": ["REQ-17"], "policy": {"device": "edge-fw-3", "policy_id": "12"}},
        {"key": "broad|edge-fw-3|policy:13", "type": "broad_rule", "status": "open", "title": "Rule allows everything", "device": "EDGE-FW-3",
         "requirement_codes": [], "policy": {"device": "edge-fw-3", "policy_id": "13"}},                       # a different policy: its own row
        {"key": "shutdown|acc-sw-b|gi0/7", "type": "port_shutdown", "status": "closed", "title": "Port shut down", "device": "ACC-SW-B", "requirement_codes": []},
    ]
    rows = group_rows(issues)
    policy12 = next(r for r in rows if r["key"] == "policy|edge-fw-3|12")
    assert policy12["kind"] == "policy" and policy12["title"] == "Policy 12 on EDGE-FW-3"
    assert [c["type"] for c in policy12["components"]] == ["excess_access", "broad_rule"]
    assert policy12["status"] == "open" and policy12["mixed"] is True                     # the most urgent status; differing components flagged
    assert policy12["requirement_codes"] == ["REQ-16", "REQ-17", "REQ-7"]
    assert len(rows) == 3                                                                # 12 (grouped), 13, the shutdown
    assert counts(issues, rows) == {"open": 2, "not_confirmed": 0, "projected": 0, "closed": 1}   # the grouped policy counts once
    assert counts(issues) == {"open": 2, "not_confirmed": 1, "projected": 0, "closed": 1}         # the underlying issues are untouched
