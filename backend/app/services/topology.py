"""Topology for the Network page: devices, cables and zones from the uploaded package, plus
fault markers from ONE identified analysis run. Nothing is invented: devices and links come
from assets.json and the cabling file; markers come from that run's stored findings."""
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import AnalysisRun, Asset, Finding, RequirementResult, Snapshot
from app.services.analysis import Package


def _marker_interfaces(evidence: dict) -> list[dict[str, str]]:
    """Interfaces a finding's own evidence points at (for drawing on the map)."""
    found = []
    shut = evidence.get("shutdown_interface")
    if shut:
        found.append({"device": shut["node"], "interface": shut["interface"]})
    vlan = evidence.get("missing_vlan")
    if vlan:
        switch, port = vlan["switch_port"]
        found.append({"device": switch, "interface": port})
        for trunk in vlan.get("trunks", {}):
            node, _, iface = trunk.partition(" ")
            found.append({"device": node, "interface": iface})
    route = evidence.get("missing_route")
    if route:
        found.append({"device": route["node"], "interface": route.get("used_interface") or ""})
    point = evidence.get("decision_point")
    if point and point.get("node"):
        found.append({"device": point["node"], "interface": point.get("output_interface") or ""})
    return found


def pick_run(db: Session, snapshot: Snapshot, run_id: int | None) -> AnalysisRun | None:
    if run_id is not None:
        run = db.get(AnalysisRun, run_id)
        return run if run is not None and run.snapshot_id == snapshot.id else None
    # By default: the latest completed ORIGINAL analysis. A candidate run (Simulation Lab) is only used when it
    # is asked for by id, because it describes a modified copy, not the snapshot.
    from app.services.twin import ensure_versions, in_version  # local import: avoids a cycle at startup
    # The active version's LATEST attempt, and only if it completed: while a re-analysis is queued/running or after it
    # failed/blocked there is no default run (an older success is never shown as current).
    latest = db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id, AnalysisRun.kind == "original",
                                                 in_version(ensure_versions(db, snapshot))).order_by(AnalysisRun.id.desc()))
    return latest if latest is not None and latest.status == "done" else None


def build_topology(db: Session, settings: Settings, snapshot: Snapshot, run: AnalysisRun | None) -> dict[str, Any]:
    package = Package(settings, snapshot)
    assets = package.json("assets_file", "assets.json")["assets"]
    cabling = package.json_file(str(package.network_dir.relative_to(package.root) / "batfish" / "layer1_topology.json"))
    by_node = {str(a["batfish_node"]).lower(): a for a in assets}

    devices = [{"id": a["id"], "name": a["display_name"], "batfish_name": str(a["batfish_node"]).lower(),
                "kind": "endpoint" if a.get("ip") else "network_device", "role": a.get("role"),
                "zone": a.get("zone"), "ip": a.get("ip"), "interfaces": a.get("interfaces", [])} for a in assets]
    links = []
    for edge in cabling.get("edges") or []:
        ends = []
        for side in ("node1", "node2"):
            node = str(edge[side]["hostname"]).lower()
            ends.append({"device": by_node.get(node, {}).get("id", node), "interface": edge[side]["interfaceName"]})
        links.append({"a": ends[0], "b": ends[1]})
    zones: dict[str, list[str]] = {}
    for d in devices:
        if d["zone"]:
            zones.setdefault(d["zone"], []).append(d["id"])

    markers, run_info, results = [], None, None
    if run is not None:
        run_info = {"id": run.id, "status": run.status, "finished_at": run.finished_at}
        asset_names = {a.id: a.batfish_name for a in db.scalars(select(Asset).where(Asset.snapshot_id == snapshot.id))}
        for f in db.scalars(select(Finding).where(Finding.run_id == run.id).order_by(Finding.id)):
            node = asset_names.get(f.asset_id)
            markers.append({"finding_id": f.id, "type": f.type, "title": f.title,
                            "device": by_node.get(node, {}).get("id") if node else None,
                            "interfaces": [{"device": by_node.get(i["device"].lower(), {}).get("id", i["device"]),
                                            "interface": i["interface"]}
                                           for i in _marker_interfaces(f.evidence or {})]})
        counts = {"pass": 0, "fail": 0, "unknown": 0}
        for status in db.scalars(select(RequirementResult.status).where(RequirementResult.run_id == run.id)):
            counts[status] = counts.get(status, 0) + 1
        results = counts
    return {"snapshot_id": snapshot.id, "devices": devices, "links": links,
            "zones": [{"name": z, "devices": ids} for z, ids in sorted(zones.items())],
            "markers_run": run_info, "requirement_counts": results, "markers": markers,
            "note": None if run is not None else "No completed analysis run yet: no fault markers."}
