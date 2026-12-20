"""Analysis runs: load an uploaded snapshot into Batfish, apply the parse gate, check
every access requirement with real traffic questions, and record findings."""
import hashlib
import json
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import __version__
from app.core.config import Settings
from app.core.time import utcnow
from app.models import (AnalysisRun, Asset, Candidate, Finding, FindingRequirement, Requirement, RequirementResult,
                        Snapshot, User)
from app.services import cabling, parse_gate, preparation
from app.services.batfish_gateway import BatfishGateway
from app.services.diagnosis import diagnose
from app.services.evidence_check import check_interfaces, check_services, evidence_findings
from app.services.hygiene import hygiene_findings
from app.services.network_facts import NetworkFacts, interface_state
from app.services.plain import failure_text
from app.services.package_check import resolve_inside
from app.services.requirements_check import build_scope_hosts, check_requirement

ACTIVE = ("queued", "running")


class AnalysisError(ValueError):
    pass


def tree_hash(folder: Path) -> str:
    """SHA-256 over every file path and its content: identifies the exact input analysed."""
    digest = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        digest.update(path.relative_to(folder).as_posix().encode())
        digest.update(b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


class Package:
    def __init__(self, settings: Settings, snapshot: Snapshot, storage_path: str | None = None) -> None:
        """storage_path overrides the snapshot's own folder (used for candidate copies)."""
        self.root = (Path(settings.data_dir).resolve() / (storage_path or snapshot.storage_path)).resolve()
        self.manifest = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))

    def path(self, relative: str) -> Path:
        found = resolve_inside(self.root, relative)
        if found is None or not found.exists():
            raise AnalysisError(f"Package file is missing: {relative}")
        return found

    def json(self, key: str, default: str) -> dict:
        return self.json_file(str(self.manifest.get(key) or default))

    def json_file(self, relative: str) -> dict:
        return json.loads(self.path(relative).read_text(encoding="utf-8"))

    @property
    def network_dir(self) -> Path:
        return self.path(str(self.manifest.get("network_folder") or "network"))


def network_dir_for(settings: Settings, snapshot: Snapshot) -> Path:
    return Package(settings, snapshot).network_dir


def create_run(db: Session, snapshot: Snapshot, user: User, *, commit: bool = True) -> AnalysisRun:
    from app.services.twin import lock_snapshot
    lock_snapshot(db, snapshot)
    if snapshot.status != "ready":
        raise AnalysisError("This snapshot is blocked by its package check. Fix the package and upload it again.")
    busy = db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id,
                                               AnalysisRun.status.in_(ACTIVE)))
    if busy is not None:
        raise AnalysisError("An analysis of this snapshot is already in progress.")
    from app.services.twin import ensure_versions  # local import: avoids a cycle at startup
    version = ensure_versions(db, snapshot, commit=False)          # every original run analyses the ACTIVE twin version
    token = uuid.uuid4().hex[:12]
    run = AnalysisRun(snapshot_id=snapshot.id, kind="original", status="queued", started_by=user.id, version_id=version.id,
                      batfish_network=f"twinsight_s{snapshot.id}_{token}", batfish_snapshot="original")
    db.add(run)
    db.flush()
    if commit:
        db.commit()
    return run


PORTLESS = {"ICMP", "ICMP6", "ICMPV6"}


def _describe(q: dict) -> str:
    """'client → server (TCP / 8000): allow'. A requirement whose protocols have no ports (ICMP) shows the protocol alone:
    'client → server (ICMP): allow' — never 'ICMP / '. Mixed protocol lists keep the ports."""
    protocols = q["ip_protocols"]
    proto_text = protocols if protocols == "any" else ",".join(protocols)
    port_based = protocols == "any" or any(str(p).upper() not in PORTLESS for p in protocols)
    ports = q.get("destination_ports")
    port_text = (ports if ports == "any" else ",".join(map(str, ports))) if port_based and ports not in (None, [], "") else ""
    inner = f"{proto_text} / {port_text}" if port_text else proto_text
    return f"{', '.join(q['sources'])} → {', '.join(q['destinations'])} ({inner}): {q['expected']}"


def describe_requirement(req) -> str:
    """The description to show for a stored requirement: rebuilt from its own fields for access requirements (so rows
    stored before the ICMP wording fix read correctly too), the stored text otherwise."""
    if getattr(req, "kind", None) != "access" or not req.source or not req.destination:
        return req.description
    protocols = "any" if req.protocol == "any" else [p for p in str(req.protocol or "").split(",") if p]
    return _describe({"sources": req.source, "destinations": req.destination, "ip_protocols": protocols or "any",
                      "destination_ports": req.ports, "expected": req.expected})


def ensure_inventory(db: Session, snapshot: Snapshot, assets: list[dict], access: list[dict],
                     services: list[dict] = (), interfaces: list[dict] = ()):
    """Store the snapshot's assets and requirements once; later runs reuse them."""
    existing_assets = {a.batfish_name: a for a in db.scalars(select(Asset).where(Asset.snapshot_id == snapshot.id))}
    if not existing_assets:
        for a in assets:
            row = Asset(snapshot_id=snapshot.id, asset_key=a["id"], name=a["display_name"],
                        batfish_name=str(a["batfish_node"]).lower(),
                        type="endpoint" if a.get("ip") else "network_device",
                        role=a.get("role"), zone=a.get("zone"), importance=a.get("importance"))
            db.add(row)
            existing_assets[row.batfish_name] = row
    existing_reqs = {r.code: r for r in db.scalars(select(Requirement).where(Requirement.snapshot_id == snapshot.id))}
    for q in access:
        if q["id"] not in existing_reqs:
            row = Requirement(snapshot_id=snapshot.id, code=q["id"], kind="access", description=_describe(q),
                              source=q["sources"], destination=q["destinations"],
                              protocol=q["ip_protocols"] if q["ip_protocols"] == "any" else ",".join(q["ip_protocols"]),
                              ports=q["destination_ports"], expected=q["expected"], enforced_by=q.get("enforced_by"))
            db.add(row)
            existing_reqs[q["id"]] = row
    db.flush()
    by_key = {a.asset_key: a for a in existing_assets.values()}
    for q in services:
        if q["id"] not in existing_reqs:
            target = by_key.get(q["asset_id"])
            row = Requirement(snapshot_id=snapshot.id, code=q["id"], kind="service",
                              description=(f"{q['asset_id']} {q['service']} service {q['expected_state']}"
                                           f"{' and listening' if q['expected_listening'] else ''} on "
                                           f"{q['protocol']}/{q['port']}"),
                              protocol=str(q["protocol"]), ports=[q["port"]],
                              expected=f"{q['expected_state']}{'_listening' if q['expected_listening'] else ''}",
                              target_asset_id=target.id if target else None)
            db.add(row)
            existing_reqs[q["id"]] = row
    for q in interfaces:
        if q["id"] not in existing_reqs:
            target = by_key.get(q["asset_id"])
            row = Requirement(snapshot_id=snapshot.id, code=q["id"], kind="interface",
                              description=(f"{q['asset_id']} {q['interface']} admin {q.get('expected_admin_state')}, "
                                           f"oper {q.get('expected_oper_state')}"),
                              expected=f"admin_{q.get('expected_admin_state')}_oper_{q.get('expected_oper_state')}",
                              target_asset_id=target.id if target else None, target_interface=q["interface"])
            db.add(row)
            existing_reqs[q["id"]] = row
    db.flush()
    return existing_assets, existing_reqs


def _evidence_records(package: "Package", kind: str) -> list[dict] | None:
    for rel in package.manifest.get("evidence_files") or []:
        if Path(str(rel)).stem == kind:
            return package.json_file(str(rel)).get("records") or []
    return None


# FLOW: Where findings are saved. A finding is linked to every requirement it explains through a join table, so
# one cause can carry several requirements and one requirement can have several findings.
def _store_findings(db: Session, run: AnalysisRun, findings: list[dict], assets_by_node: dict,
                    reqs_by_code: dict) -> None:
    for f in findings:
        asset = assets_by_node.get(str(f.get("node") or "").lower())
        finding = Finding(run_id=run.id, type=f["type"], title=f["title"], summary=f["summary"],
                          asset_id=asset.id if asset else None, evidence=f["evidence"],
                          grouping_key=f["grouping_key"], review_status="open")
        db.add(finding)
        db.flush()
        for code in dict.fromkeys(f["evidence"]["requirement_codes"]):
            db.add(FindingRequirement(finding_id=finding.id, requirement_id=reqs_by_code[code].id))


def _check_requirements(db: Session, run: AnalysisRun, snapshot: Snapshot, package: "Package",
                        gateway: BatfishGateway) -> None:
    assets = package.json("assets_file", "assets.json")["assets"]
    requirements = package.json("requirements_file", "requirements.json")
    access = requirements.get("access") or []
    services = requirements.get("services") or []
    interfaces = requirements.get("interfaces") or []
    scopes = requirements.get("scopes") or {}
    assets_by_node, reqs_by_code = ensure_inventory(db, snapshot, assets, access, services, interfaces)

    # --- Batfish facts (shut interfaces included, as in the tested S7 check) ---
    interface_rows = gateway.question("interfaceProperties", excludeShutInterfaces=False)
    run.config_facts = {"interfaces": interface_state(interface_rows)}   # kept for issue tracking (W2)
    cable_file = package.json_file(str(package.network_dir.relative_to(package.root) / "batfish" / "layer1_topology.json"))
    facts = NetworkFacts(interface_rows, gateway.question("layer3Edges"), gateway.question("routes"),
                         cable_file.get("edges") or [], assets)

    # --- access requirements: Batfish traffic checks ---
    scope_hosts = build_scope_hosts(scopes, assets, interface_rows)
    from app.services.management import device_addresses
    device_ips = device_addresses(interface_rows, assets)
    access_results = {}
    for q in access:
        result = check_requirement(gateway, q, scope_hosts, device_ips)
        access_results[q["id"]] = result
        db.add(RequirementResult(run_id=run.id, requirement_id=reqs_by_code[q["id"]].id, status=result["status"],
                                 coverage=result["coverage"], disposition=result["disposition"],
                                 detail={k: result.get(k) for k in ("flows", "failed_flows", "notes", "blocked_by_policy", "limitation")}))

    # --- service and interface requirements: recorded evidence (Python) ---
    service_records = _evidence_records(package, "services")
    interface_records = _evidence_records(package, "interfaces")
    service_results = check_services(services, service_records or [])
    interface_results = check_interfaces(interfaces, interface_records or [])
    for code, result in {**service_results, **interface_results}.items():
        record = result.get("record") or {}
        recorded = ", ".join(f"{k}={record[k]}" for k in ("state", "listening", "admin_state", "oper_state")
                             if record.get(k) is not None)
        db.add(RequirementResult(run_id=run.id, requirement_id=reqs_by_code[code].id, status=result["status"],
                                 coverage=result["coverage"], disposition=f"{result['coverage']}: {recorded}" if recorded else None,
                                 detail={"record": result.get("record"), "original_record": result.get("original_record"),
                                         "problems": result.get("problems", []),
                                         "record_index": result.get("record_index"),
                                         "matching_records": result.get("matching_records", []),
                                         "notes": result["notes"]}))

    # --- findings: network diagnosis, evidence, hygiene ---
    expectations = {q["id"]: q["expected"] for q in access}
    network = diagnose(gateway, access_results, expectations, facts)
    # Phase 3 — static checks for masked faults (findings only; requirement totals are untouched)
    from app.services.diagnosis import _flow_text
    from app.services.masked import merge_vlan_findings, policy_order_concerns, vlan_path_gaps

    from app.services.diagnosis import _decision_hop, lookup_policy
    static_diag: dict = {"policy_order": {}, "vlan_path": {}, "policy_order_block": {}}

    def decide(flow: dict, trace: dict, node: str) -> str | None:
        """The analysis's deciding policy for THIS flow at THIS firewall (a filter step at that hop), else None."""
        point = _decision_hop(trace, {"PERMITTED", "DENIED"})
        if not point or str(point["node"]).lower() != node:
            return None
        try:
            pid = lookup_policy(gateway, point, flow).get("policy_id")
        except Exception:
            return None
        return str(pid) if pid else None
    network = merge_vlan_findings(network, vlan_path_gaps(facts, assets, access_results, static_diag["vlan_path"]))
    evidence = evidence_findings(services, service_results, interfaces, interface_results, access, access_results,
                                 scopes, {a["id"]: a for a in assets})
    configs = {str(a["batfish_node"]).lower(): package.path(a["config_file"]).read_text(encoding="utf-8", errors="replace")
               for a in assets}
    hygiene = hygiene_findings(configs)
    # A verified policy_deny whose firewall configuration shows a LATER accepting policy for the same flow becomes
    # "Required access blocked by policy order" (policy_order_block.py); anything less keeps the plain finding.
    from app.services.policy_order_block import upgrade_policy_denies
    network = upgrade_policy_denies(network, configs, access_results, static_diag["policy_order_block"])
    # A denial at a Cisco ASA filter: name the exact access-list entry when the engine's deciding line maps onto one
    # entry of the uploaded access-list (asa_acl.py); otherwise the finding says the entry is unverified.
    from app.services.asa_acl import refine_findings as refine_asa_findings
    network = refine_asa_findings(network, configs, static_diag)
    concerns = policy_order_concerns(configs, access_results, expectations, decide, _flow_text, static_diag["policy_order"])
    # Structured diagnostics: what was evaluated, what was not determined and why. "No findings" never implies success.
    run.config_facts = {**(run.config_facts or {}), "static_checks": static_diag}
    by_key = {f["grouping_key"]: f for f in network if f["type"] == "excess_access" and f["grouping_key"]}
    for h in hygiene:  # a broad rule that causes violations is linked to them (shared evidence)
        related = by_key.get(h["grouping_key"])
        if related:
            codes = related["evidence"]["requirement_codes"]
            h["evidence"]["requirement_codes"] = list(codes)
            h["summary"] += f" It is the rule behind the forbidden traffic in {', '.join(codes)}."
        else:
            h["summary"] += " No tested requirement is violated through it, but it can let untested traffic through."
    _store_findings(db, run, network + evidence + hygiene + concerns, assets_by_node, reqs_by_code)


def execute_run(run_id: int, settings: Settings, session_factory: sessionmaker,
                gateway_factory: Callable[[Settings], BatfishGateway]) -> None:
    """Runs in the background. Never raises: every outcome is recorded on the run."""
    db = session_factory()
    try:
        run = db.get(AnalysisRun, run_id)
        snapshot = db.get(Snapshot, run.snapshot_id)
        run.status = "running"
        db.commit()
        try:
            from app.services.twin import run_storage_path  # local import: avoids a cycle at startup
            candidate = db.get(Candidate, run.candidate_id) if run.candidate_id else None
            package = Package(settings, snapshot, run_storage_path(db, run))   # candidate copy, version, or the upload
            network_dir = package.network_dir
            run.input_hash = tree_hash(network_dir)
            gateway = gateway_factory(settings)
            run.engine_versions = {"twinsight": __version__, **gateway.versions()}
            db.commit()
            # Prepared forwarding-analysis copy (services/preparation.py): the few management settings the engine rejects
            # are blanked in a COPY under this run's staging folder; the upload / version / candidate files are untouched.
            # Nothing is copied when there is nothing to prepare. The engine then loads the prepared copy under its own
            # snapshot name, recorded on the run before any downstream query.
            staging_root = Path(settings.data_dir).resolve() / "staging" / f"run_{run.id}"
            prep = preparation.prepare_network(network_dir, staging_root / "prepared" / "network")
            prep["source"] = {"kind": run.kind, "snapshot_id": snapshot.id, "version_id": run.version_id,
                              "candidate_id": run.candidate_id, "run_id": run.id, "network_hash": run.input_hash,
                              "storage_path": run_storage_path(db, run)}
            engine_dir = network_dir
            if prep["applied"]:
                engine_dir = Path(prep["path"])
                prep["path"] = str(engine_dir.parent.relative_to(Path(settings.data_dir).resolve()))
                run.batfish_snapshot = f"{run.batfish_snapshot}-prepared"
            prep["snapshot_used"] = run.batfish_snapshot
            run.parse_report = {"preparation": prep}
            db.commit()
            # FLOW: This is where configurations leave TwinSight: the engine loads the network folder (or its prepared copy)
            # under a network name unique to this run. Everything below asks the engine questions about that load.
            gateway.load_snapshot(run.batfish_network, run.batfish_snapshot, engine_dir)
            raw = {q: gateway.question(q) for q in parse_gate.PARSE_QUESTIONS}
            # Cables: resolve the package's endpoint names to the engine's (exact, case, or a unique declared
            # name), stage a translated copy and load it ONCE when anything was translated, then check binding.
            cabling_rel = str(package.network_dir.relative_to(package.root) / "batfish" / "layer1_topology.json")
            try:
                cables = (package.json_file(cabling_rel) or {}).get("edges") or []
            except FileNotFoundError:
                cables = []   # the parse gate's cable count rule reports the missing file
            interface_rows = gateway.question("interfaceProperties", excludeShutInterfaces=False)
            resolution = cabling.resolve(cables, interface_rows)
            report: dict[str, Any] = {"alias_available": resolution["alias_available"],
                                      "translations": resolution["translations"],
                                      "unresolved": resolution["problems"], "snapshot_used": run.batfish_snapshot,
                                      "staged": None}
            if resolution["translations"] and not resolution["problems"]:
                staged = cabling.stage(engine_dir, staging_root, resolution["edges"])   # from the prepared copy when there is one
                run.batfish_snapshot = f"{run.batfish_snapshot}-cabled"   # a new name: the untouched load is kept
                gateway.load_snapshot(run.batfish_network, run.batfish_snapshot, staged)
                raw = {q: gateway.question(q) for q in parse_gate.PARSE_QUESTIONS}
                interface_rows = gateway.question("interfaceProperties", excludeShutInterfaces=False)
                report.update(snapshot_used=run.batfish_snapshot,
                              staged={"path": str(staged.parent.relative_to(Path(settings.data_dir).resolve())),
                                      "hash": tree_hash(staged)})
            problems = cabling.problem_messages(resolution["problems"])
            if not resolution["problems"]:
                bound = cabling.binding(resolution["edges"], gateway.question("layer1Edges"), interface_rows)
                report.update(bound=bound["bound"], inactive=bound["inactive"], unbound=bound["unbound"])
                problems += cabling.binding_messages(bound)
            summary = (snapshot.package_check or {}).get("summary", {})
            gate = parse_gate.evaluate(raw, int(summary.get("configs", 0)), int(summary.get("cables", 0)), problems)
            prep["snapshot_used"] = run.batfish_snapshot
            run.parse_report = {"gate": gate, "raw": raw, "cabling": report, "preparation": prep}
            db.commit()  # evidence collected so far is kept even if a later step fails
            if gate["gate"] == "passed":
                _check_requirements(db, run, snapshot, package, gateway)
                run.status = "done"
                if candidate is not None:  # a config fix is checked by Batfish; an assumed restart is not
                    candidate.result_state = "projected" if any(r.get("projection") for kind in ("services", "interfaces")
                                                                for r in (_evidence_records(package, kind) or [])) else "verified"
            else:
                run.status = "blocked"
        except Exception as exc:  # recorded for the analyst; details stay server-side
            db.rollback()
            run = db.get(AnalysisRun, run_id)
            run.status = "failed"
            run.error = failure_text(exc)
        run.finished_at = utcnow()
        db.commit()
    finally:
        db.close()
