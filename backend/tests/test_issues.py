"""W2 — issue keys, confirmation rules and statuses across versions (pure functions, no Batfish).

Every scenario runs twice: once with names like the demo packages and once with renamed devices, interfaces,
addresses, VLANs, policy IDs and requirement IDs, to prove nothing is tied to one package.
"""
import pytest

from app.services.issues import VersionView, confirm, evaluate_chain, issue_key, norm_iface, static_routes

NAMES = [
    dict(sw="sw2", access="GigabitEthernet0/2", trunk="GigabitEthernet0/24", other_trunk="GigabitEthernet0/23",
         gw="i-fw", fw="p-fw", vlan=40, net="10.10.40.0/24", part="10.10.40.0/25", policy="40", code="REQ-03",
         fcode="REQ-09", src="10.10.30.10", dst="10.10.40.10", port=1433, svc="SVC-02", asset="web-s", ifcode="IF-07"),
    dict(sw="core-sw-9", access="GigabitEthernet1/0/7", trunk="TenGigabitEthernet1/0/48",
         other_trunk="TenGigabitEthernet1/0/47", gw="edge-gw", fw="fw-north", vlan=217, net="172.31.64.0/20",
         part="172.31.64.0/21", policy="913", code="ACC-77", fcode="DENY-5", src="192.168.5.21", dst="172.31.70.4",
         port=8443, svc="CHK-SVC-1", asset="ledger-01", ifcode="LINK-3"),
]


@pytest.fixture(params=NAMES, ids=["demo-like", "renamed"])
def n(request):
    return request.param


# ------------------------------------------------------------------ builders
def flow(n, start=None, port=None):
    return {"src": n["src"], "dst": n["dst"], "protocol": "TCP", "port": port or n["port"], "start": start or "host-a"}


def switch_cfg(n, access_shut=False, trunk_vlans="10,20", access_present=True, trunk_line=None, explicit_no_shut=False):
    parts = [f"hostname {n['sw'].upper()}", "!"]
    if access_present:
        parts += [f"interface {n['access']}", " switchport mode access", f" switchport access vlan {n['vlan']}"]
        parts += [" shutdown"] if access_shut else ([" no shutdown"] if explicit_no_shut else [])
        parts += ["!"]
    parts += [f"interface {n['trunk']}", " switchport mode trunk",
              trunk_line or f" switchport trunk allowed vlan {trunk_vlans}", "!",
              f"interface {n['other_trunk']}", " switchport mode trunk",
              f" switchport trunk allowed vlan {n['vlan']}", "!", "end", ""]
    return "\n".join(parts)


def fw_cfg(n, routes=()):
    lines = ["config system interface", "    edit \"port1\"", "        set ip 10.0.0.1 255.255.255.252", "    next", "end",
             "config router static"]
    for i, (dst, extra) in enumerate(routes, start=1):
        lines += [f"    edit {i}", f"        set dst {dst}", "        set gateway 10.0.0.2",
                  "        set device \"port1\""] + [f"        {e}" for e in extra] + ["    next"]
    lines += ["end", ""]
    return "\n".join(lines)


def rows(n, admin_up=True, trunk_allowed="10,20", access=True, trunk=True):
    out = []
    if access:
        out.append({"node": n["sw"], "interface": n["access"], "admin_up": admin_up, "switchport_mode": "ACCESS",
                    "allowed_vlans": None, "access_vlan": n["vlan"]})
    if trunk:
        out.append({"node": n["sw"], "interface": n["trunk"], "admin_up": True, "switchport_mode": "TRUNK",
                    "allowed_vlans": trunk_allowed})
    out.append({"node": n["sw"], "interface": n["other_trunk"], "admin_up": True, "switchport_mode": "TRUNK",
                "allowed_vlans": str(n["vlan"])})
    # the gateway end, as new runs record it (Phase 3: every affected end is confirmed by its own role)
    out.append({"node": n["gw"], "interface": "x", "admin_up": True, "switchport_mode": None, "allowed_vlans": None,
                "access_vlan": None, "encapsulation_vlan": n["vlan"], "primary_address": "10.9.9.1/24"})
    return out


def view(number, findings=(), results=None, interfaces=None, configs=None, candidate=None, file_status=()):
    configs = configs or {}

    def config_for(node):
        node = node.lower()
        return (f"configs/{node}.cfg", configs[node]) if node in configs else (None, None)
    return VersionView(number=number, candidate_id=candidate, run_id=100 + number, findings=list(findings),
                       results=results or {}, interfaces=interfaces, file_status=list(file_status),
                       config_for=config_for)


def shutdown_finding(n, fid=1, iface=None):
    return {"id": fid, "type": "port_shutdown", "title": "Required access fails: port shut down", "summary": "s",
            "node": n["sw"], "evidence": {"requirement_codes": [n["code"]], "flow": flow(n),
                                          "shutdown_interface": {"node": n["sw"], "interface": iface or n["access"],
                                                                 "admin_up": False}}}


def vlan_finding(n, fid=2):
    return {"id": fid, "type": "missing_vlan", "title": "VLAN missing", "summary": "s", "node": n["sw"],
            "grouping_key": f"{n['sw']}:trunk-vlan:{n['vlan']}",
            "evidence": {"requirement_codes": [n["code"]], "flow": flow(n),
                         "missing_vlan": {"vlan": n["vlan"], "gateway": n["gw"], "gateway_interface": "x",
                                          "switch_port": [n["sw"], n["access"]],
                                          "trunks": {f"{n['sw']} {n['trunk']}": "10,20"}}}}


def route_finding(n, fid=3):
    return {"id": fid, "type": "missing_route", "title": "missing route", "summary": "s", "node": n["fw"],
            "evidence": {"requirement_codes": [n["code"]], "flow": flow(n),
                         "missing_route": {"node": n["fw"], "network": n["net"], "next_hop": "10.0.0.2"}}}


def policy_finding(n, fid, code, f):
    return {"id": fid, "type": "policy_deny", "title": "blocked", "summary": "s", "node": n["gw"],
            "evidence": {"requirement_codes": [code], "flow": f, "decision_point": {"node": n["gw"]},
                         "policy": {"policy_id": n["policy"], "action": "deny"}}}


def flow_result(status, f, dispositions, coverage="complete"):
    return {"status": status, "coverage": coverage, "detail": {"flows": [dict(f, dispositions=dispositions)]}}


def service_finding(n, fid=7, observed="2026-10-14T09:00:00+03:00"):
    return {"id": fid, "type": "service_stopped", "title": "Service recorded as not running", "summary": "s",
            "node": n["asset"], "evidence": {"requirement_codes": [n["svc"]],
                                              "record": {"state": "stopped", "observed_at": observed, "source": "cmdb"}}}


def by_type(issues, kind):
    [found] = [i for i in issues if i["type"] == kind]
    return found


# ------------------------------------------------------------------ the agreed example
def test_fixing_the_shutdown_closes_it_and_reveals_the_vlan_issue(n):
    v0 = view(0, [shutdown_finding(n)], results={n["code"]: flow_result("fail", flow(n), ["NEIGHBOR_UNREACHABLE"])},
              interfaces=rows(n, admin_up=False), configs={n["sw"]: switch_cfg(n, access_shut=True)})
    v1 = view(1, [vlan_finding(n)], results={n["code"]: flow_result("fail", flow(n), ["NEIGHBOR_UNREACHABLE"])},
              interfaces=rows(n), configs={n["sw"]: switch_cfg(n, explicit_no_shut=True)}, candidate=5)
    issues = evaluate_chain([v0, v1])
    shut, vlan = by_type(issues, "port_shutdown"), by_type(issues, "missing_vlan")
    assert shut["status"] == "closed" and shut["closed_in"] == {"version": 1, "candidate_id": 5}
    assert shut["label"] == "Closed in v1 by candidate #5"
    assert any("administratively enabled" in e for e in shut["evidence"])
    assert vlan["status"] == "open" and vlan["revealed_in"] == 1
    assert vlan["label"] == "Open – revealed after applying v1"
    assert v1.results[n["code"]]["status"] == "fail"           # the requirement still fails: tracked separately


# ------------------------------------------------------------------ shutdown closure (correction 2)
def shut_closed(n, **kw):
    v = view(1, interfaces=kw.get("interfaces", rows(n)), configs=kw.get("configs", {n["sw"]: switch_cfg(n)}),
             file_status=kw.get("file_status", ()))
    return confirm("port_shutdown", {"device": n["sw"], "interface": n["access"]}, v)


def test_shutdown_closes_only_when_enabled_present_and_parsed(n):
    assert shut_closed(n)[0] == "closed"
    assert shut_closed(n, configs={n["sw"]: switch_cfg(n, explicit_no_shut=True)})[0] == "closed"


@pytest.mark.parametrize("case", ["admin_unknown", "admin_down", "missing_in_analysis", "missing_in_config",
                                  "still_shut_in_config", "no_interface_state", "file_not_read", "config_unreadable"])
def test_shutdown_is_not_confirmed_without_full_evidence(n, case):
    kw = {}
    if case == "admin_unknown":
        kw["interfaces"] = rows(n, admin_up=None)               # no "shutdown" line, but not CONFIRMED enabled
    elif case == "admin_down":
        kw["interfaces"] = rows(n, admin_up=False)
    elif case == "missing_in_analysis":
        kw["interfaces"] = rows(n, access=False)
    elif case == "missing_in_config":
        kw["configs"] = {n["sw"]: switch_cfg(n, access_present=False)}
    elif case == "still_shut_in_config":
        kw["configs"] = {n["sw"]: switch_cfg(n, access_shut=True)}
    elif case == "no_interface_state":
        kw["interfaces"] = None                                 # an analysis from before W2
    elif case == "file_not_read":
        kw["file_status"] = [{"File_Name": f"configs/{n['sw']}.cfg", "Status": "FAILED"}]
    elif case == "config_unreadable":
        kw["configs"] = {}
    state, evidence = shut_closed(n, **kw)
    assert state == "not_confirmed", (case, evidence)
    assert evidence and evidence[0]


def test_absence_of_the_shutdown_line_alone_never_closes(n):
    """Regression for the correction: the config has no 'shutdown', but the analysis did not confirm admin up."""
    v0 = view(0, [shutdown_finding(n)], interfaces=rows(n, admin_up=False), configs={n["sw"]: switch_cfg(n, access_shut=True)})
    v1 = view(1, [], interfaces=rows(n, admin_up=None), configs={n["sw"]: switch_cfg(n)}, candidate=2)
    [issue] = evaluate_chain([v0, v1])
    assert issue["status"] == "not_confirmed" and issue["closed_in"] is None and issue["label"] == "Not confirmed"


# ------------------------------------------------------------------ VLAN closure (correction 3)
def vlan_confirm(n, **kw):
    subject = issue_key(vlan_finding(n))[1]
    v = view(1, interfaces=kw.get("interfaces", rows(n, trunk_allowed=f"10,20,{n['vlan']}")),
             configs=kw.get("configs", {n["sw"]: switch_cfg(n, trunk_vlans=f"10,20,{n['vlan']}")}))
    return confirm("missing_vlan", subject, v)


def test_vlan_closes_when_the_identified_trunk_allows_it(n):
    state, evidence = vlan_confirm(n)
    assert state == "closed" and n["trunk"] in evidence[0]


@pytest.mark.parametrize("case", ["trunk_missing_in_analysis", "trunk_missing_in_config", "unreadable_syntax",
                                  "still_missing_in_config", "still_missing_in_analysis", "no_interface_state"])
def test_vlan_not_confirmed_cases(n, case):
    allowed = f"10,20,{n['vlan']}"
    kw = {}
    if case == "trunk_missing_in_analysis":    # another trunk does allow the VLAN: that is not the identified one
        kw["interfaces"] = rows(n, trunk=False)
    elif case == "trunk_missing_in_config":
        kw["configs"] = {n["sw"]: switch_cfg(n, trunk_vlans=allowed).replace(f"interface {n['trunk']}", "interface Vlan999")}
    elif case == "unreadable_syntax":
        kw["configs"] = {n["sw"]: switch_cfg(n, trunk_line=f" switchport trunk allowed vlan add {n['vlan']} extra")}
    elif case == "still_missing_in_config":
        kw["configs"] = {n["sw"]: switch_cfg(n, trunk_vlans="10,20")}
    elif case == "still_missing_in_analysis":
        kw["interfaces"] = rows(n, trunk_allowed="10,20")
    elif case == "no_interface_state":
        kw["interfaces"] = None
    state, evidence = vlan_confirm(n, **kw)
    assert state == "not_confirmed", (case, evidence)
    if case == "unreadable_syntax":
        assert "could not be read" in evidence[0]


# ------------------------------------------------------------------ route closure (correction 1)
def route_confirm(n, cfg, device=None):
    v = view(1, configs={device or n["fw"]: cfg})
    return confirm("missing_route", {"device": n["fw"], "network": n["net"]}, v)


def _dst(network):
    import ipaddress
    net = ipaddress.ip_network(network)
    return f"{net.network_address} {net.netmask}"


def test_route_closes_only_with_an_exact_prefix_route_on_that_device(n):
    assert route_confirm(n, fw_cfg(n, [(_dst(n["net"]), [])]))[0] == "closed"
    assert route_confirm(n, fw_cfg(n, [(n["net"], [])]))[0] == "closed"          # 'set dst a.b.c.d/len' form


@pytest.mark.parametrize("case", ["part_of_network", "default_only", "other_device", "disabled", "blackhole", "none"])
def test_route_not_confirmed_cases(n, case):
    cfg = {"part_of_network": fw_cfg(n, [(_dst(n["part"]), [])]),
           "default_only": fw_cfg(n, [("0.0.0.0 0.0.0.0", [])]),
           "other_device": fw_cfg(n, [(_dst(n["net"]), [])]),
           "disabled": fw_cfg(n, [(_dst(n["net"]), ["set status disable"])]),
           "blackhole": fw_cfg(n, [(_dst(n["net"]), ["set blackhole enable"])]),
           "none": fw_cfg(n)}[case]
    state, evidence = route_confirm(n, cfg, device="another-router" if case == "other_device" else None)
    assert state == "not_confirmed", (case, evidence)
    if case == "part_of_network":
        assert "exactly" in evidence[0] and n["part"] in evidence[0]


def test_cisco_static_routes_are_read_exactly(n):
    import ipaddress
    net = ipaddress.ip_network(n["net"])
    cfg = f"hostname R1\n!\nip route {net.network_address} {net.netmask} 10.0.0.2\nip route vrf X 0.0.0.0 0.0.0.0 1.1.1.1\nend\n"
    assert [r["network"] for r in static_routes(cfg)] == [str(net)]
    v = view(1, configs={n["fw"]: cfg})
    assert confirm("missing_route", {"device": n["fw"], "network": n["net"]}, v)[0] == "closed"


# ------------------------------------------------------------------ flows: policy deny / connectivity / forbidden
def test_a_policy_issue_closes_only_when_every_flow_it_blocked_passes(n):
    f1, f2 = flow(n), flow(n, start="host-b", port=n["port"] + 1)
    other = "OTHER-" + n["code"]
    v0 = view(0, [policy_finding(n, 1, n["code"], f1), policy_finding(n, 2, other, f2)])
    [issue] = evaluate_chain([v0])
    assert issue["requirement_codes"] == sorted([n["code"], other]) and issue["finding_ids"] == [1, 2]
    half = view(1, results={n["code"]: flow_result("pass", f1, ["ACCEPTED"]),
                            other: flow_result("fail", f2, ["DENIED_OUT"])}, candidate=3)
    [issue] = evaluate_chain([v0, half])
    assert issue["status"] == "not_confirmed" and "DENIED_OUT" in issue["evidence"][0]
    both = view(1, results={n["code"]: flow_result("pass", f1, ["ACCEPTED"]),
                            other: flow_result("pass", f2, ["ACCEPTED"])}, candidate=3)
    [issue] = evaluate_chain([v0, both])
    assert issue["status"] == "closed" and len(issue["evidence"]) == 2


def test_only_the_exact_flow_confirms(n):
    f = flow(n)
    v0 = view(0, [policy_finding(n, 1, n["code"], f)])
    different_start = view(1, results={n["code"]: flow_result("pass", dict(f, start="elsewhere"), ["ACCEPTED"])})
    different_port = view(1, results={n["code"]: flow_result("pass", dict(f, port=1), ["ACCEPTED"])})
    for v in (different_start, different_port):
        [issue] = evaluate_chain([v0, v])
        assert issue["status"] == "not_confirmed"


def test_unknown_or_untested_requirement_is_not_confirmed(n):
    f = flow(n)
    finding = {"id": 1, "type": "connectivity_failure", "title": "t", "summary": "s", "node": n["sw"],
               "evidence": {"requirement_codes": [n["code"]], "flow": f}}
    v0 = view(0, [finding])
    unknown = view(1, results={n["code"]: {"status": "unknown", "coverage": "not_tested", "detail": {"flows": []}}})
    [issue] = evaluate_chain([v0, unknown])
    assert issue["status"] == "not_confirmed" and "unknown" in issue["evidence"][0]
    errored = view(1, results={n["code"]: {"status": "unknown", "coverage": "complete",
                                           "detail": {"flows": [dict(f, dispositions=[], query_error="x")]}}})
    assert evaluate_chain([v0, errored])[0]["status"] == "not_confirmed"


def test_forbidden_access_closes_when_the_violating_flows_are_stopped(n):
    f = flow(n)
    finding = {"id": 1, "type": "excess_access", "title": "t", "summary": "s", "node": n["gw"],
               "grouping_key": f"{n['gw']}:policy:{n['policy']}",
               "evidence": {"requirement_codes": [n["fcode"]],
                            "violations": [{"code": n["fcode"], "policy": {"policy_id": n["policy"]},
                                            "flows": [dict(f, dispositions=["ACCEPTED"])]}]}}
    v0 = view(0, [finding])
    still = view(1, results={n["fcode"]: flow_result("pass", f, ["EXITS_NETWORK"], coverage="sample")})
    assert evaluate_chain([v0, still])[0]["status"] == "not_confirmed"
    stopped = view(1, results={n["fcode"]: flow_result("pass", f, ["DENIED_IN"], coverage="sample")}, candidate=8)
    issue = evaluate_chain([v0, stopped])[0]
    assert issue["status"] == "closed" and "Traffic blocked" in issue["evidence"][0]


def test_broad_rule_closes_when_the_policy_no_longer_accepts_everything(n):
    broad = ("config firewall address\n    edit \"all\"\n        set subnet 0.0.0.0 0.0.0.0\n    next\nend\n"
             "config firewall service custom\n    edit \"ALL\"\n        set protocol IP\n    next\nend\n"
             "config firewall policy\n    edit {p}\n        set srcintf \"any\"\n        set dstintf \"any\"\n"
             "        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set action accept\n"
             "        set service \"ALL\"\n    next\nend\n")
    finding = {"id": 1, "type": "broad_rule", "title": "t", "summary": "s", "node": n["gw"],
               "evidence": {"requirement_codes": [], "policy": {"policy_id": n["policy"]}}}
    v0 = view(0, [finding])
    kept = view(1, configs={n["gw"]: broad.format(p=n["policy"])})
    assert evaluate_chain([v0, kept])[0]["status"] == "not_confirmed"
    removed = view(1, configs={n["gw"]: broad.format(p="99999")}, candidate=4)
    assert evaluate_chain([v0, removed])[0]["status"] == "closed"


# ------------------------------------------------------------------ carrying, reopening, normalisation
def test_not_confirmed_stays_visible_across_later_versions(n):
    v0 = view(0, [route_finding(n)], configs={n["fw"]: fw_cfg(n)})
    v1 = view(1, [], configs={n["fw"]: fw_cfg(n)}, candidate=2)
    v2 = view(2, [], configs={n["fw"]: fw_cfg(n, [(_dst(n["part"]), [])])}, candidate=3)
    [issue] = evaluate_chain([v0, v1, v2])
    assert issue["status"] == "not_confirmed" and issue["status_since"] == 1 and issue["last_seen"]["version"] == 0


def test_a_closed_issue_that_comes_back_is_reopened(n):
    v0 = view(0, [shutdown_finding(n)])
    v1 = view(1, [], interfaces=rows(n), configs={n["sw"]: switch_cfg(n)}, candidate=2)
    v2 = view(2, [shutdown_finding(n, fid=9)], candidate=3)
    [issue] = evaluate_chain([v0, v1, v2])
    assert issue["status"] == "reopened" and issue["label"] == "Reopened in v2" and issue["finding_ids"] == [9]
    v3 = view(3, [], interfaces=rows(n), configs={n["sw"]: switch_cfg(n)}, candidate=6)
    [issue] = evaluate_chain([v0, v1, v2, v3])
    assert issue["status"] == "closed" and issue["closed_in"] == {"version": 3, "candidate_id": 6}


def test_short_and_full_interface_names_are_one_issue(n):
    short = n["access"].replace("GigabitEthernet", "Gi").replace("TenGigabitEthernet", "Te")
    assert norm_iface(short) == norm_iface(n["access"])
    v0 = view(0, [shutdown_finding(n)])
    v1 = view(1, [shutdown_finding(n, fid=5, iface=short)])
    [issue] = evaluate_chain([v0, v1])
    assert issue["status"] == "open" and issue["revealed_in"] is None


def test_firewall_port_names_are_not_mistaken_for_abbreviations():
    assert norm_iface("port2") == "port2" and norm_iface("vlan30") == "vlan30"


# ------------------------------------------------------------------ services and recorded observations
def svc_result(coverage, status="pass", observed=None):
    record = {"state": "running", "observed_at": observed, "source": "probe"}
    return {"status": status, "coverage": coverage,
            "detail": {"record": record, "original_record": {"state": "stopped", "observed_at": "2026-10-14T09:00:00+03:00",
                                                             "source": "cmdb"}}}


def test_a_projected_service_stays_projected_until_a_newer_observation(n):
    v0 = view(0, [service_finding(n)], results={n["svc"]: svc_result("recorded", "fail", "2026-10-14T09:00:00+03:00")})
    v1 = view(1, [], results={n["svc"]: svc_result("projected")}, candidate=4)
    v2 = view(2, [], results={n["svc"]: svc_result("projected")}, candidate=5)    # a later configuration repair
    [issue] = evaluate_chain([v0, v1, v2])
    assert issue["status"] == "projected" and issue["label"] == "Projected as resolved; pending fresh evidence"
    assert issue["closed_in"] is None and "stopped" in issue["evidence"][1] and issue["status_since"] == 1
    same_time = view(3, [], results={n["svc"]: svc_result("recorded", observed="2026-10-14T09:00:00+03:00")})
    assert evaluate_chain([v0, v1, v2, same_time])[0]["status"] == "not_confirmed"
    newer = view(3, [], results={n["svc"]: svc_result("recorded", observed="2026-11-02T08:00:00+03:00")}, candidate=7)
    issue = evaluate_chain([v0, v1, v2, newer])[0]
    assert issue["status"] == "closed" and "2026-11-02" in issue["evidence"][0]


def test_a_configuration_change_never_closes_a_recorded_interface_issue(n):
    finding = {"id": 1, "type": "interface_recorded_down", "title": "t", "summary": "s", "node": n["sw"],
               "target_interface": n["access"],
               "evidence": {"requirement_codes": [n["ifcode"]],
                            "record": {"admin_state": "up", "oper_state": "down", "observed_at": "2026-10-14T09:00:00+03:00"}}}
    v0 = view(0, [finding])
    still_recorded = view(1, [], results={n["ifcode"]: {"status": "fail", "coverage": "recorded", "detail": {}}},
                          interfaces=rows(n), configs={n["sw"]: switch_cfg(n)})
    [issue] = evaluate_chain([v0, still_recorded])
    assert issue["status"] == "not_confirmed"
    assert issue_key(finding)[0].endswith(norm_iface(n["access"]))
