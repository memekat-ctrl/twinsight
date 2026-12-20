"""One evidence foundation for a tested flow, shared by the Network page and the path AI.

For one run and one flow: the requirements that test exactly this flow (and whether this traffic outcome meets
them), the run's findings related to it (and how), and the dated recorded observations for both endpoints.
Each part keeps its source: a requirement verdict, a diagnosed finding and a recorded observation are different
kinds of evidence and are never merged into one claim.
"""
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import AnalysisRun, Asset, Finding, FindingRequirement, Requirement, RequirementResult, Snapshot
from app.services.analysis import describe_requirement

RECORDED_TYPES = {"service_stopped", "interface_recorded_down"}


def intended_access(db: Session, run: AnalysisRun, src_ip: str, dst_ip: str, protocol: str, port: int | None) -> list[dict]:
    """Requirements of this run whose tested flows include exactly this flow."""
    found = []
    rows = db.execute(select(Requirement, RequirementResult).join(RequirementResult, RequirementResult.requirement_id == Requirement.id)
                      .where(RequirementResult.run_id == run.id, Requirement.kind == "access")).all()
    for req, res in rows:
        for flow in (res.detail or {}).get("flows") or []:
            if (flow.get("src"), flow.get("dst"), str(flow.get("protocol", "")).upper(), flow.get("port")) == (src_ip, dst_ip, protocol.upper(), port):
                found.append({"code": req.code, "expected": req.expected, "status": res.status, "description": describe_requirement(req)})
                break
    return found


def verdict(expected: str, outcome: str) -> bool | None:
    """Does this traffic outcome meet the requirement? None when the outcome is unknown."""
    if outcome == "unknown":
        return None
    return outcome == "accepted" if expected == "allow" else outcome == "failed" if expected == "deny" else None


def same_flow(a: dict, b: dict) -> bool:
    """Exactly the same flow: source, destination, protocol and port, plus the start point when both record one.
    a / b are {"src", "dst", "protocol", "port", "start"?} dicts."""
    if not a.get("src") or not b.get("src"):
        return False
    if (a["src"], a.get("dst")) != (b["src"], b.get("dst")):
        return False
    if str(a.get("protocol") or "").upper() != str(b.get("protocol") or "").upper() or a.get("port") != b.get("port"):
        return False
    if a.get("start") and b.get("start") and str(a["start"]).lower() != str(b["start"]).lower():
        return False
    return True


def finding_flows(ev: dict) -> list[dict]:
    """Every exact flow a finding's evidence names: its own flow, or the flows of its violations."""
    flows = [ev["flow"]] if (ev.get("flow") or {}).get("src") else []
    for r in (ev.get("policy_order") or {}).get("flows") or []:       # an order-blocked finding may cover several flows
        if r.get("src") and not any(all(str(r.get(k)) == str(f.get(k)) for k in ("src", "dst", "protocol", "port")) for f in flows):
            flows.append({k: r.get(k) for k in ("src", "dst", "protocol", "port", "start")})
    for v in ev.get("violations") or []:
        flows += [f for f in v.get("flows") or [] if f.get("src")]
        if (v.get("flow") or {}).get("src"):
            flows.append(v["flow"])
    return flows


# Only "same flow" establishes a finding as THIS flow's cause. Everything else is context.
CAUSE = "same flow"


def _details(ev: dict, owners: dict[str, str]) -> list[str]:
    from app.services.ai_chat import finding_details  # the same wording as the chat facts
    return finding_details(ev, owners)


def flow_evidence(db: Session, settings: Settings, run: AnalysisRun, result: dict[str, Any]) -> dict[str, Any]:
    flow = result["flow"]
    src, dst = flow["source"], flow["destination"]
    requirements = intended_access(db, run, src["ip"], dst["ip"], flow["protocol"], flow["port"])
    for r in requirements:
        r["met"] = verdict(r["expected"], result["outcome"])
    codes = {r["code"] for r in requirements}

    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.snapshot_id == run.snapshot_id))}
    by_node = {a.batfish_name.lower(): a for a in assets.values() if a.batfish_name}
    path_assets = {by_node[h["node"].lower()].asset_key for h in result.get("hops") or [] if h.get("node", "").lower() in by_node}
    endpoints = {src["id"], dst["id"]}
    this = {"src": src["ip"], "dst": dst["ip"], "protocol": flow["protocol"], "port": flow["port"], "start": flow.get("start")}

    owners: dict[str, str] = {}
    try:
        from app.services.analysis import Package  # local import: avoids a cycle at startup
        from app.services.interface_facts import interface_owners
        from app.services.twin import run_storage_path
        pkg = Package(settings, db.get(Snapshot, run.snapshot_id), run_storage_path(db, run))
        owners = interface_owners(pkg, pkg.json("assets_file", "assets.json")["assets"])
    except Exception:
        owners = {}  # configuration unreadable: addresses stay plain addresses
    related, seen = [], set()
    for f in db.scalars(select(Finding).where(Finding.run_id == run.id).order_by(Finding.id)):
        fcodes = set(db.scalars(select(Requirement.code).join(FindingRequirement, FindingRequirement.requirement_id == Requirement.id)
                                .where(FindingRequirement.finding_id == f.id)))
        ev = f.evidence or {}
        asset = assets.get(f.asset_id).asset_key if f.asset_id in assets else None
        if any(same_flow(x, this) for x in finding_flows(ev)):
            relation = CAUSE
        elif fcodes & codes:
            relation = "same requirement, a different tested flow" if finding_flows(ev) else "same requirement (no single flow recorded)"
        elif f.type in RECORDED_TYPES and asset in endpoints:
            relation = "recorded at an endpoint of this flow"
        elif asset in path_assets and f.type not in RECORDED_TYPES:
            relation = "at a device on this path (context only)"
        else:
            continue
        if f.id in seen:
            continue
        seen.add(f.id)
        related.append({"id": f.id, "type": f.type, "title": f.title, "summary": f.summary, "relation": relation,
                        "device": assets[f.asset_id].name if f.asset_id in assets else None,
                        "requirement_codes": sorted(fcodes), "details": _details(ev, owners),
                        "policies": policy_refs_of(ev, this, assets[f.asset_id].batfish_name if f.asset_id in assets else None)})

    records = []
    try:
        from app.services.analysis import Package  # local import: avoids a cycle at startup
        from app.services.twin import run_storage_path
        package = Package(settings, db.get(Snapshot, run.snapshot_id), run_storage_path(db, run))
        for rel in package.manifest.get("evidence_files") or []:
            kind = str(rel).rsplit("/", 1)[-1].removesuffix(".json")
            if kind not in ("services", "interfaces"):
                continue
            for r in package.json_file(str(rel)).get("records") or []:
                if isinstance(r, dict) and r.get("asset_id") in endpoints:
                    records.append({"kind": kind[:-1], **r})
    except Exception:
        records = []  # evidence files unreadable: say nothing rather than guess
    return {"requirements": requirements, "related_findings": related, "records": records}


def policy_refs_of(ev: dict, this: dict, finding_device: str | None) -> list[dict]:
    """The firewall policies a finding's own evidence names, each with its device and whether it was looked up FOR
    THIS EXACT FLOW (the flow the analysis tested at the policy's filter step): a deny or forbidden-access finding's
    policy is verified only for the flow it was looked up with; a broad-rule or policy-order reading is never a
    traffic decision. Read from structured fields only, never from titles or summaries."""
    refs: list[dict] = []

    def add(pid, device, verified, role):
        if pid is not None and str(pid).strip():
            refs.append({"policy_id": str(pid).strip(), "device": (device or finding_device or "").lower() or None,
                         "verified_for_this_flow": bool(verified), "role": role})
    if (ev.get("policy") or {}).get("policy_id") is not None:
        flow = ev.get("flow") or {}
        point = ev.get("decision_point") or {}
        add(ev["policy"]["policy_id"], point.get("node"), bool(flow.get("src")) and same_flow(flow, this) and bool(point),
            "deciding policy of the finding's own tested flow" if point else "policy named by the finding")
    for v in ev.get("violations") or []:
        looked_up = (v.get("flows") or [None])[0] or v.get("flow") or {}
        if (v.get("policy") or {}).get("policy_id") is not None:
            add(v["policy"]["policy_id"], v.get("node"), bool((looked_up or {}).get("src")) and same_flow(looked_up, this),
                "permitting policy of the violation's example flow")
    order = ev.get("policy_order") or {}
    for key in ("effective_policy", "later_policy"):
        add(order.get(key), order.get("firewall"), False, "configuration concern (policy order), not a traffic decision")
    return refs


def evidence_lines(bundle: dict[str, Any]) -> list[str]:
    """The same evidence, as FACTS lines for the AI."""
    lines = []
    for r in bundle["requirements"]:
        met = {True: "this outcome MEETS it", False: "this outcome VIOLATES it", None: "cannot be judged (outcome unknown)"}[r["met"]]
        lines.append(f"REQUIREMENT VERDICT: {r['code']} expects '{r['expected']}' ({r['description']}); {met}")
    for f in bundle["related_findings"]:
        detail = f"[{f['type']}] {f['summary']}" + (f"; {'; '.join(f['details'])}" if f["details"] else "")
        if f["relation"] == CAUSE:
            lines.append(f"DIAGNOSED FOR THIS FLOW (this exact flow, in this run): {detail}")
        else:
            lines.append(f"RELATED CONTEXT ({f['relation']}; NOT established as this flow's cause): {detail}")
    for r in bundle["records"]:
        what = r.get("service") or r.get("interface") or "?"
        state = ", ".join(f"{k}={r[k]}" for k in ("state", "listening", "admin_state", "oper_state") if k in r)
        lines.append(f"RECORDED OBSERVATION (not live state): {r.get('asset_id')} {r['kind']} {what}: {state}; "
                     f"observed {r.get('observed_at') or 'at an unknown time'}, source {r.get('source') or 'unknown'}")
        if r.get("projection") and r["kind"] == "interface":
            lines.append(f"PROJECTED INTERFACE RESTORATION (pending fresh evidence; not an observation; enables no traffic path): "
                         f"{r.get('asset_id')} {what}; assumed admin_state={r['projection'].get('admin_state')}, "
                         f"oper_state={r['projection'].get('oper_state')}")
        elif r.get("projection"):
            lines.append(f"PROJECTED SERVICE RECOVERY (pending fresh evidence): {r.get('asset_id')} {what}; "
                         f"assumed state={r['projection'].get('state')}, listening={r['projection'].get('listening')}")
    return lines
