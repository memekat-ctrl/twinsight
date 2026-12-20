"""Required access blocked by policy order.

The traffic analysis can show that an allowed connection is denied by a verified firewall policy X (a `policy_deny`
finding). This check asks one more question of the firewall's own configuration: does a LATER policy Y match the same
traffic and accept it, so that Y is never reached only because X comes first? When — and only when — every part of that
can be established, the finding becomes `policy_order_blocks_access`, which names both policies and a CANDIDATE repair
(move Y above X). Otherwise the plain `policy_deny` finding is kept unchanged and the reason is recorded in the run's
diagnostics.

What must hold (all of it; anything short of it keeps `policy_deny`):
- the deciding policy X was VERIFIED for this exact flow at this filter (lookup status "verified"), with action deny;
- the static model of the firewall reads X as the first policy matching the flow (cross-check "agrees");
- a later policy Y is a definite match with action accept;
- every policy between X and Y is a DEFINITE non-match. A policy there that cannot be evaluated statically means the
  model cannot say what would take the traffic first, so nothing is claimed.

What is NOT claimed: that moving Y above X is safe, or that it opens nothing else. Y's match conditions describe Y, not
the effect of the move on every other requirement. The candidate must be simulated and every requirement compared
before and after; the issue closes only when the affected requirements are re-tested and accepted (issues.py).

Policy ids are the devices' own keys and survive a move; an unnamed policy is referred to by its id.
"""
from __future__ import annotations

from typing import Any

from app.services.diagnosis import LOOKUP_VERIFIED
from app.services.masked import CONCERN_NOTE, evaluate_policy_order, static_flow

TYPE = "policy_order_blocks_access"


def _policy_text(pid: Any, name: str | None) -> str:
    return f"policy {pid}" + (f" ({name})" if name else "")


def _flow_text(flow: dict, labelled: dict | None) -> str:
    src = (labelled or {}).get("src_label") or flow.get("src")
    dst = (labelled or {}).get("dst_label") or flow.get("dst")
    port = "" if flow.get("port") is None else f"/{flow['port']}"
    return f"{src} → {dst} {str(flow.get('protocol') or '').upper()}{port}"


def _labelled_flow(access_results: dict | None, code: str, flow: dict) -> dict | None:
    """The analysis's own flow record (with its labels) for this requirement and exact flow, if present."""
    for f in ((access_results or {}).get(code) or {}).get("flows") or []:
        if (str(f.get("src")), str(f.get("dst")), str(f.get("protocol") or "").upper(), str(f.get("port"))) == \
           (str(flow.get("src")), str(flow.get("dst")), str(flow.get("protocol") or "").upper(), str(flow.get("port"))):
            return f
    return None


def later_accepting_policy(static: dict) -> tuple[dict | None, list[str], str | None]:
    """From an evaluate_policy_order() result whose effective policy denies: (the first later policy that is a definite
    match with action accept, the ids between them, reason when there is none). `verdicts` is in configuration order."""
    effective = str(static.get("effective"))
    actions = {str(m["id"]): m for m in static.get("matched") or []}
    ids = [str(pid) for pid in (static.get("verdicts") or {})]
    if effective not in ids:
        return None, [], "the effective policy is not in the static evaluation"
    between: list[str] = []
    for pid in ids[ids.index(effective) + 1:]:
        verdict = static["verdicts"][pid]
        if verdict is None:
            return None, between, f"policy {pid}, after policy {effective}, could not be evaluated statically"
        if verdict is True:
            if actions.get(pid, {}).get("action") == "accept":
                return actions[pid], between, None
            between.append(pid)                     # a later deny that also matches: recorded, and the search goes on
    return None, between, "no later policy matches this flow with action accept"


# FLOW: A plain "blocked by policy X" finding is upgraded to "blocked by policy order" only when the FortiGate's
# own configuration shows a later policy that would accept the same traffic. Every condition that fails keeps
# the plain finding and records why, so the stronger claim is never made on partial evidence.
def upgrade(finding: dict, configs: dict[str, str], access_results: dict | None = None,
            diagnostics: dict | None = None) -> dict | None:
    """The `policy_order_blocks_access` finding for one `policy_deny` finding, or None (keep the original)."""
    from app.services.config_edit import is_fortios
    diag = diagnostics if diagnostics is not None else {}
    diag.setdefault("kept_policy_deny", [])
    ev = finding.get("evidence") or {}
    policy, point, flow = ev.get("policy") or {}, ev.get("decision_point") or {}, ev.get("flow") or {}
    codes = list(ev.get("requirement_codes") or [])
    code = codes[0] if codes else ""

    def keep(reason: str) -> None:
        diag["kept_policy_deny"].append({"requirement": code, "firewall": str(point.get("node") or finding.get("node")),
                                         "policy": policy.get("policy_id"), "reason": reason})

    if finding.get("type") != "policy_deny" or not policy.get("policy_id") or not point.get("node"):
        return None
    if (policy.get("lookup") or {}).get("status") != LOOKUP_VERIFIED:
        keep("the deciding policy was not verified for this exact flow"); return None
    node = str(point["node"]).lower()
    text = configs.get(node)
    if text is None:
        keep("no configuration for this firewall"); return None
    if not is_fortios(text):
        keep("only FortiGate policies are modelled"); return None
    sflow = static_flow(flow, point.get("packet"))
    static = evaluate_policy_order(text, sflow, point.get("input_interface"), point.get("output_interface"), "allow",
                                   decided_policy=str(policy["policy_id"]), cross_checked=True)
    # FLOW: Two independent readings must agree: TwinSight's own reading of the policy list has to name the same
    # deciding policy as the engine's traffic analysis did. If it does not, nothing is upgraded.
    if static["state"] != "determined" or static["cross_check"] != "agrees":
        keep(static.get("note") or "the static model is not determined for this flow"); return None
    if static["effective_action"] != "deny":
        keep("the static model reads the effective policy's action as accept, which contradicts the traffic analysis"); return None
    later, between, why = later_accepting_policy(static)
    if later is None:
        keep(why or "no later accepting policy"); return None

    fw = node.upper()
    x, y = str(static["effective"]), str(later["id"])
    x_name = policy.get("policy_name") or next((m["name"] for m in static["matched"] if str(m["id"]) == x), "") or None
    y_name = later.get("name") or None
    labelled = _labelled_flow(access_results, code, flow)
    text_flow = _flow_text(flow, labelled)
    flow_record = {"src": flow.get("src"), "dst": flow.get("dst"), "protocol": flow.get("protocol"), "port": flow.get("port"),
                   "start": flow.get("start"), "code": code, "in_iface": point.get("input_interface"),
                   "out_iface": point.get("output_interface"), "text": text_flow,
                   **({"icmp_type": sflow["icmp_type"]} if sflow.get("icmp_type") is not None else {})}
    between_text = (f" The {len(between)} polic{'y' if len(between) == 1 else 'ies'} between them "
                    f"({', '.join(between)}) also match{'es' if len(between) == 1 else ''} and den{'ies' if len(between) == 1 else 'y'} it.") if between else ""
    summary = (f"{code}: {text_flow} is blocked at {fw} by {_policy_text(x, x_name)}, which comes first. "
               f"A later policy, {_policy_text(y, y_name)}, matches the same traffic and would accept it, but is never reached."
               f"{between_text} "
               f"Candidate repair: test moving policy {y} above policy {x} in Simulation Lab, then compare every requirement before "
               f"and after. Policy {y}'s match conditions do not show what else the move would open; the candidate is not "
               f"verified until that comparison is done.")
    return {"type": TYPE, "node": point["node"],
            "grouping_key": f"{node}:policy-order-block:{x}:{y}",
            "title": "Required access blocked by policy order",
            "summary": summary,
            "evidence": {**ev,
                         "policy_order": {"firewall": node, "effective_policy": x, "effective_name": x_name, "effective_action": "deny",
                                          "later_policy": y, "later_name": y_name, "later_action": "accept", "between": between,
                                          "expected": "allow", "matched_in_order": static["matched"], "flows": [flow_record],
                                          "cross_check": "agrees", "source": "traffic analysis (verified deciding policy) + static policy-order check",
                                          "note": CONCERN_NOTE},
                         "candidate_repair": {"operation": "move_policy", "device": node, "policy_id": y, "before": x,
                                              "status": "candidate — not verified; simulate and compare every requirement"}}}


def _flows_text(flows: list[dict]) -> str:
    """"LAB-CLIENT → LAB-SERVER TCP/8000 and ICMP" when the flows share endpoints, else the full texts joined."""
    texts = [f["text"] for f in flows]
    heads = {t.rsplit(" ", 1)[0] for t in texts}
    if len(heads) == 1 and len(texts) > 1:
        head = heads.pop()
        tails = [t.rsplit(" ", 1)[1] for t in texts]
        return f"{head} {', '.join(tails[:-1])} and {tails[-1]}"
    return ", ".join(texts[:-1]) + (f" and {texts[-1]}" if len(texts) > 1 else texts[0])


def merge_same_cause(findings: list[dict]) -> list[dict]:
    """One fault, one finding: order-blocked findings with the same firewall, blocking policy and unreached policy (the
    grouping key) become ONE finding naming every requirement and every flow. The first finding's own flow, trace,
    decision point and policy stay as the primary evidence; the other flows are kept in policy_order.flows, which the
    issue's closure rule, the path evidence and the AI facts all read. Other findings pass through unchanged."""
    out: list[dict] = []
    merged: dict[str, dict] = {}
    for f in findings:
        if f.get("type") != TYPE or not f.get("grouping_key"):
            out.append(f)
            continue
        key = f["grouping_key"]
        if key not in merged:
            merged[key] = {**f, "evidence": {**f["evidence"], "policy_order": {**f["evidence"]["policy_order"],
                                                                               "flows": list(f["evidence"]["policy_order"]["flows"])}}}
            out.append(merged[key])
            continue
        m = merged[key]
        for code in f["evidence"].get("requirement_codes") or []:
            if code not in m["evidence"]["requirement_codes"]:
                m["evidence"]["requirement_codes"].append(code)
        for record in f["evidence"]["policy_order"]["flows"]:
            if record not in m["evidence"]["policy_order"]["flows"]:
                m["evidence"]["policy_order"]["flows"].append(record)
        order = m["evidence"]["policy_order"]
        codes = sorted(m["evidence"]["requirement_codes"])
        m["evidence"]["requirement_codes"] = codes
        x, y = order["effective_policy"], order["later_policy"]
        between = order.get("between") or []
        between_text = (f" The {len(between)} polic{'y' if len(between) == 1 else 'ies'} between them "
                        f"({', '.join(between)}) also match{'es' if len(between) == 1 else ''} and den{'ies' if len(between) == 1 else 'y'} it.") if between else ""
        m["summary"] = (f"{', '.join(codes)}: {_flows_text(order['flows'])} are blocked at {order['firewall'].upper()} by "
                        f"{_policy_text(x, order.get('effective_name'))}, which comes first. "
                        f"A later policy, {_policy_text(y, order.get('later_name'))}, matches the same traffic and would accept it, but is never reached."
                        f"{between_text} "
                        f"Candidate repair: test moving policy {y} above policy {x} in Simulation Lab, then compare every requirement before "
                        f"and after. Policy {y}'s match conditions do not show what else the move would open; the candidate is not "
                        f"verified until that comparison is done.")
    return out


def upgrade_policy_denies(findings: list[dict], configs: dict[str, str], access_results: dict | None = None,
                          diagnostics: dict | None = None) -> list[dict]:
    """Every finding unchanged, except a `policy_deny` that meets all the conditions above, which is replaced; the
    replacements that share one cause are merged into one finding."""
    out = []
    for f in findings:
        replaced = upgrade(f, configs, access_results, diagnostics) if f.get("type") == "policy_deny" else None
        out.append(replaced or f)
    return merge_same_cause(out)
