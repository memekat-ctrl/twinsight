"""Policy-order concerns across versions: the state comes from a supported static re-evaluation of EACH version's own
configuration. Becoming the first match is a transition — still unresolved only while it contradicts the requirement;
a later correction closes the concern; later versions inherit the resolution; an unsupported or unreadable re-check
stays Not confirmed. Every case also runs with renamed firewalls, interfaces, address objects and policy ids.

Combined-package shape (generic here): a broad policy P first, then a deny D that contradicts an allow requirement, and
an accept A that contradicts a deny requirement. Removing P makes D effective (still contradicting); changing D to
accept resolves it; narrowing A so it no longer matches the forbidden flow resolves A's concern."""
import pytest

from app.services.issues import VersionView, evaluate_chain, policy_order_state

NAMES = [
    dict(fw="i-fw", src_if="v20", dst_if="v30", src_net="10.10.20.0 255.255.255.0", src_host="10.10.20.21", one_host="10.10.20.10",
         dst_net="10.10.30.0 255.255.255.0", dst_host="10.10.30.10", P="5", D="40", A="50", port=22),
    dict(fw="core-fw-7", src_if="seg-ops", dst_if="seg-ledger", src_net="172.20.4.0 255.255.255.0", src_host="172.20.4.33", one_host="172.20.4.9",
         dst_net="172.31.9.0 255.255.255.0", dst_host="172.31.9.15", P="913", D="1402", A="1777", port=2222),
]


@pytest.fixture(params=NAMES, ids=["demo-like", "renamed"])
def n(request):
    return request.param


def config(n, *, broad=True, d_action="deny", a_src="SRC-NET", unsupported=False):
    """One firewall: P (accept all, optional) → D (allow-requirement flow, d_action) → A (deny-requirement flow, accept)."""
    pol = []
    if broad:
        pol.append((n["P"], "all", "all", "ALL", "accept"))
    pol.append((n["D"], "SRC-NET", "DST-NET", "SVC", d_action))
    pol.append((n["A"], a_src, "DST-NET", "SVC", "accept"))
    lines = ["config system interface", f'    edit "{n["src_if"]}"', "    next", f'    edit "{n["dst_if"]}"', "    next", "end",
             "config firewall address", '    edit "SRC-NET"', f"        set subnet {n['src_net']}", "    next",
             '    edit "ONE-HOST"', f"        set subnet {n['one_host']} 255.255.255.255", "    next",
             '    edit "DST-NET"', f"        set subnet {n['dst_net']}", "    next", "end",
             "config firewall service custom", '    edit "SVC"', f"        set tcp-portrange {n['port']}", "    next", "end",
             "config firewall policy"]
    for pid, src, dst, svc, action in pol:
        lines += [f"    edit {pid}", f'        set name "p{pid}"', f'        set srcintf "{n["src_if"]}"', f'        set dstintf "{n["dst_if"]}"',
                  f'        set srcaddr "{src}"', f'        set dstaddr "{dst}"', f"        set action {action}", '        set schedule "always"',
                  f'        set service "{svc}"'] + (['        set internet-service enable'] if unsupported and pid == n["A"] else []) + ["    next"]
    lines.append("end")
    return "\n".join(lines) + "\n"


def flow(n, src=None):
    return {"src": src or n["src_host"], "dst": n["dst_host"], "protocol": "tcp", "port": n["port"], "start": "pc",
            "in_iface": n["src_if"], "out_iface": n["dst_if"], "text": "PC → SRV"}


def view(number, cfg, findings=(), candidate=None):
    return VersionView(number=number, version_id=number, candidate_id=candidate, run_id=100 + number, findings=list(findings), results={},
                       interfaces=None, file_status=[{"File_Name": "configs/fw.cfg", "Status": "PASSED"}],
                       config_for=lambda _node, cfg=cfg: ("configs/fw.cfg", cfg) if cfg is not None else (None, None))


def concern(n, later, expected, fid):
    return {"id": fid, "type": "policy_order_concern", "title": f"Configuration concern: policy {later}", "summary": "s", "node": n["fw"],
            "device": n["fw"].upper(), "grouping_key": None,
            "evidence": {"requirement_codes": ["REQ-X"], "source": "static policy-order check",
                         "policy_order": {"firewall": n["fw"], "effective_policy": n["P"], "later_policy": later, "expected": expected,
                                          "flows": [flow(n)]}}}


def d_subject(n):
    return {"device": n["fw"], "effective": n["P"], "later": n["D"], "expected": "allow", "flows": [flow(n)]}


def a_subject(n):
    return {"device": n["fw"], "effective": n["P"], "later": n["A"], "expected": "deny", "flows": [flow(n)]}


# ---------------------------------------------------------------- one version at a time
def test_while_the_broad_policy_is_first_the_later_contradiction_is_the_concern(n):
    status, state, _ = policy_order_state(d_subject(n), view(0, config(n)))
    assert (status, state) == ("not_confirmed", "later_contradicts")


def test_becoming_effective_while_still_contradicting_is_a_transition_not_a_resolution(n):
    status, state, evidence = policy_order_state(d_subject(n), view(1, config(n, broad=False)))
    assert (status, state) == ("not_confirmed", "effective_contradicts")
    assert f"Policy {n['D']} is now the FIRST policy" in evidence[0] and "not a resolution" in evidence[0]


def test_correcting_the_effective_policy_resolves_the_concern(n):
    status, state, evidence = policy_order_state(d_subject(n), view(2, config(n, broad=False, d_action="accept")))
    assert (status, state) == ("closed", "resolved")
    assert "as the first policy with action allow, which agrees with the requirement (allow)" in evidence[0]


def test_a_later_policy_whose_action_now_agrees_is_resolved_too(n):
    status, state, _ = policy_order_state(d_subject(n), view(2, config(n, broad=True, d_action="accept")))
    assert (status, state) == ("closed", "resolved")


def test_narrowing_a_permit_so_it_no_longer_matches_the_forbidden_flow_resolves_it(n):
    assert policy_order_state(a_subject(n), view(0, config(n)))[:2] == ("not_confirmed", "later_contradicts")
    status, state, evidence = policy_order_state(a_subject(n), view(3, config(n, broad=False, a_src="ONE-HOST")))
    assert (status, state) == ("closed", "resolved")
    assert f"policy {n['A']} is disabled or a definite non-match" in evidence[0]


@pytest.mark.parametrize("case", ["unreadable", "unsupported", "no_flows"])
def test_an_unsupported_or_incomplete_recheck_stays_not_confirmed(n, case):
    subject = a_subject(n)
    if case == "unreadable":
        v = view(3, None)
    elif case == "unsupported":
        v = view(3, config(n, broad=False, unsupported=True))
    else:
        subject, v = {**subject, "flows": []}, view(3, config(n, broad=False, a_src="ONE-HOST"))
    status, state, _ = policy_order_state(subject, v)
    assert (status, state) == ("not_confirmed", "not_determined"), case


# ---------------------------------------------------------------- across versions (the twin's history)
def test_the_lifecycle_across_versions_and_resolution_inherited_by_later_versions(n):
    v0 = view(0, config(n), [concern(n, n["D"], "allow", 1), concern(n, n["A"], "deny", 2)])
    v1 = view(1, config(n, broad=False), candidate=11)                                          # broad policy removed
    v2 = view(2, config(n, broad=False, d_action="accept"), candidate=12)                       # D corrected
    v3 = view(3, config(n, broad=False, d_action="accept", a_src="ONE-HOST"), candidate=13)     # A narrowed
    v4 = view(4, config(n, broad=False, d_action="accept", a_src="ONE-HOST"), candidate=14)     # an unrelated later repair

    def state_of(chain, later):
        [issue] = [i for i in evaluate_chain(chain) if i["type"] == "policy_order_concern" and f"later={later}" in i["key"] or
                   (i["type"] == "policy_order_concern" and str(later) in i["key"].split("|"))]
        return issue

    d1 = state_of([v0, v1], n["D"])
    assert (d1["status"], d1["concern_state"]) == ("not_confirmed", "effective_contradicts")
    d2 = state_of([v0, v1, v2], n["D"])
    assert (d2["status"], d2["concern_state"]) == ("closed", "resolved")
    assert d2["closed_in"] == {"version": 2, "candidate_id": 12}                                # provenance of the correction
    assert [h.get("concern_state") for h in d2["history"]] == ["later_contradicts", "effective_contradicts", "resolved"]
    a3 = state_of([v0, v1, v2, v3], n["A"])
    assert (a3["status"], a3["concern_state"], a3["closed_in"]["version"]) == ("closed", "resolved", 3)
    # a later version that keeps the corrected configuration keeps both resolutions and their original provenance
    for issue in (state_of([v0, v1, v2, v3, v4], n["D"]), state_of([v0, v1, v2, v3, v4], n["A"])):
        assert issue["status"] == "closed" and issue["concern_state"] == "resolved"
    assert state_of([v0, v1, v2, v3, v4], n["D"])["closed_in"]["version"] == 2


def test_a_historical_view_keeps_its_own_state_and_the_current_view_its_own(n):
    """Viewing v1 (historical) still shows the transition; viewing v3 (current) shows the resolution — each from its own
    configuration, never the other's. Stored history steps keep the state they had."""
    v0 = view(0, config(n), [concern(n, n["D"], "allow", 1)])
    v1 = view(1, config(n, broad=False), candidate=11)
    v2 = view(2, config(n, broad=False, d_action="accept"), candidate=12)
    [historical] = [i for i in evaluate_chain([v0, v1]) if i["type"] == "policy_order_concern"]
    [current] = [i for i in evaluate_chain([v0, v1, v2]) if i["type"] == "policy_order_concern"]
    assert historical["concern_state"] == "effective_contradicts" and current["concern_state"] == "resolved"
    assert current["history"][1]["concern_state"] == "effective_contradicts"               # the transition stays in the history
    assert current["history"][0]["finding_ids"] == [1]                                       # the original finding link survives
