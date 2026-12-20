"""Static package check: is the uploaded snapshot package complete and self-consistent?

Generalised from TwinSight_Baseline_01/validate_package.py. Nothing is hardcoded:
counts are read from the package itself. Problems are reported as issues instead of
stopping at the first one, so the analyst sees everything at once.

- error   -> the package is blocked; analysis must not run on it
- warning -> analysis can run, but the result is less complete (for example, no
             service evidence means those checks will be "unknown")

This does NOT prove that Batfish can parse the configs or that the network behaves
correctly. Batfish parsing is checked in the next step.
"""
import ipaddress
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from app.services import package_provenance

SUPPORTED_SCHEMA_VERSIONS = {1}
HOSTNAME_PATTERN = re.compile(r'^\s*(?:hostname\s+(\S+)|set hostname\s+"([^"]+)")', re.MULTILINE)


class _Report:
    def __init__(self) -> None:
        self.issues: list[dict[str, str]] = []

    def error(self, code: str, message: str, file: str | None = None) -> None:
        self.issues.append({"severity": "error", "code": code, "message": message, "file": file or ""})

    def warning(self, code: str, message: str, file: str | None = None) -> None:
        self.issues.append({"severity": "warning", "code": code, "message": message, "file": file or ""})

    @property
    def has_errors(self) -> bool:
        return any(i["severity"] == "error" for i in self.issues)


def find_package_root(extracted: Path) -> Path | None:
    """The package root is the folder holding manifest.json. Exactly one is allowed."""
    manifests = [p for p in extracted.rglob("manifest.json") if p.is_file()]
    if len(manifests) != 1:
        return None
    return manifests[0].parent


# SECURITY: the file names written in manifest.json come from the uploader. This stops a manifest from pointing
# the checker, or a later analysis, at files outside the extracted package.
def resolve_inside(root: Path, relative: str) -> Path | None:
    """Resolve a path written inside the package, refusing anything that escapes it."""
    rel = PurePosixPath(str(relative).replace("\\", "/"))
    if rel.is_absolute() or ".." in rel.parts:
        return None
    path = (root / rel).resolve()
    return path if path.is_relative_to(root.resolve()) else None


def _load_json(root: Path, relative: str, report: _Report) -> Any:
    path = resolve_inside(root, relative)
    if path is None:
        report.error("unsafe_reference", f"Path points outside the package: {relative}", relative)
        return None
    if not path.is_file():
        report.error("missing_file", f"Required file is missing: {relative}", relative)
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        report.error("invalid_json", f"Not valid JSON ({exc.__class__.__name__}).", relative)
        return None


def _config_hostname(text: str) -> str | None:
    match = HOSTNAME_PATTERN.search(text)
    if not match:
        return None
    return (match.group(1) or match.group(2)).lower()


def _scopes(root: Path, assets: dict[str, dict]) -> dict[str, Any]:
    """Per asset: the package's own account of a reconstructed configuration file (transformations.json schema 2)."""
    doc = package_provenance.load(root)
    if doc is None:
        return {}
    out: dict[str, Any] = {}
    for aid, asset in assets.items():
        scope = package_provenance.config_scope(root, str(asset.get("config_file") or ""), doc)
        if scope is not None:
            out[aid] = scope
    return out


# FLOW: The static package check: plain Python over the package's own JSON and configuration text, before the
# analysis engine is involved. It cross-checks the parts against each other (assets, configuration hostnames,
# cables, requirement scopes, evidence records); a single error blocks the snapshot.
def check_package(root: Path) -> dict[str, Any]:
    report = _Report()
    summary: dict[str, Any] = {"devices": 0, "configs": 0, "cables": 0, "access_requirements": 0,
                               "service_requirements": 0, "interface_requirements": 0,
                               "service_records": 0, "interface_records": 0}
    manifest_info: dict[str, Any] = {}

    # ---- manifest ----
    manifest = _load_json(root, "manifest.json", report) or {}
    if manifest:
        if manifest.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
            report.error("unsupported_version", f"Unsupported package schema_version: {manifest.get('schema_version')!r}.", "manifest.json")
        if not str(manifest.get("name") or "").strip():
            report.error("manifest_field", "manifest.json needs a 'name'.", "manifest.json")
        manifest_info = {k: manifest.get(k) for k in ("name", "network_id", "snapshot_at", "synthetic", "schema_version")}
    network_folder = str(manifest.get("network_folder") or "network")
    assets_file = str(manifest.get("assets_file") or "assets.json")
    requirements_file = str(manifest.get("requirements_file") or "requirements.json")
    evidence_files = manifest.get("evidence_files") or []

    # ---- network folder: what Batfish will load ----
    network = resolve_inside(root, network_folder)
    configs: dict[str, Path] = {}
    cabling_rel = f"{network_folder}/batfish/layer1_topology.json"
    if network is None or not network.is_dir():
        report.error("missing_network", f"Network folder is missing: {network_folder}/", network_folder)
    else:
        config_dir = network / "configs"
        if not config_dir.is_dir():
            report.error("missing_configs", f"Configs folder is missing: {network_folder}/configs/", network_folder)
        else:
            configs = {p.name: p for p in sorted(config_dir.glob("*.cfg")) if p.is_file()}
            others = [p.name for p in config_dir.iterdir() if p.is_file() and p.suffix != ".cfg"]
            if not configs:
                report.error("no_configs", "No .cfg files found in the configs folder.", f"{network_folder}/configs")
            if others:
                report.warning("ignored_files", f"Files without .cfg are ignored: {', '.join(others[:5])}", f"{network_folder}/configs")
        if not (network / "batfish" / "layer1_topology.json").is_file():
            report.error("missing_cabling",
                         "Cabling file is missing. Without it the analysis pairs interfaces by subnet only, and VLAN faults can look healthy.",
                         cabling_rel)
    summary["configs"] = len(configs)

    # ---- assets ----
    assets_doc = _load_json(root, assets_file, report) or {}
    assets = assets_doc.get("assets") if isinstance(assets_doc, dict) else None
    by_id: dict[str, dict] = {}
    by_node: dict[str, dict] = {}
    used_configs: set[str] = set()
    if assets_doc and not isinstance(assets, list):
        report.error("assets_format", "assets.json needs an 'assets' list.", assets_file)
    for a in assets or []:
        aid = str(a.get("id") or "")
        if not aid:
            report.error("asset_field", "An asset has no 'id'.", assets_file)
            continue
        if aid in by_id:
            report.error("duplicate_asset", f"Duplicate asset id: {aid}", assets_file)
            continue
        # zone is optional: firewalls, routers and switches sit between zones rather than in one.
        missing = [k for k in ("display_name", "batfish_node", "config_file", "interfaces") if not a.get(k)]
        if missing:
            report.error("asset_field", f"Asset {aid} is missing: {', '.join(missing)}", assets_file)
            continue
        node = str(a["batfish_node"]).lower()
        if node in by_node:
            report.error("duplicate_node", f"Two assets use the configuration hostname {node}.", assets_file)
            continue
        by_id[aid], by_node[node] = a, a
        cfg_path = resolve_inside(root, a["config_file"])
        if cfg_path is None or not cfg_path.is_file():
            report.error("missing_config", f"Asset {aid}: config file not found: {a['config_file']}", assets_file)
        else:
            used_configs.add(cfg_path.name)
            hostname = _config_hostname(cfg_path.read_text(encoding="utf-8", errors="replace"))
            if hostname is None:
                report.error("no_hostname", f"No hostname found in {a['config_file']}.", a["config_file"])
            elif hostname != node:
                report.error("hostname_mismatch",
                             f"Asset {aid}: config hostname '{hostname}' does not match batfish_node '{node}'.",
                             a["config_file"])
        if package_provenance.is_projection(a):
            report.warning("projection_config",
                           f"Asset {aid}: its configuration file is declared an analysis projection ({a.get('model_type')}): "
                           "hardening and management settings were removed from it on purpose, so compliance results on this "
                           "package will be Unknown. Upload a package whose configuration files are the authoritative source "
                           "(a scoped reconstruction with transformations.json, or the full export).", assets_file)
        if a.get("ip"):
            try:
                ipaddress.ip_interface(f"{a['ip']}/{a.get('prefix_length', 32)}")
            except ValueError:
                report.error("bad_ip", f"Asset {aid}: invalid IP address {a['ip']!r}.", assets_file)
            if cfg_path is not None and cfg_path.is_file() and re.search(r'^\s*set hostname "', cfg_path.read_text(encoding="utf-8", errors="replace"), re.M):
                report.warning("endpoint_with_device_config",
                               f"Asset {aid} has a host ip but a FortiOS configuration: it is treated as an endpoint, so traffic to its "
                               "addresses counts as host traffic, not as traffic to a network device.", assets_file)
    for name in sorted(set(configs) - used_configs):
        report.warning("undescribed_config", f"{name} is not described in {assets_file}.", f"{network_folder}/configs/{name}")
    summary["devices"] = len(by_id)

    # ---- cabling ----
    cabling = _load_json(root, cabling_rel, report) if network is not None and network.is_dir() and \
        (network / "batfish" / "layer1_topology.json").is_file() else None
    edges = cabling.get("edges") if isinstance(cabling, dict) else None
    if cabling is not None and not isinstance(edges, list):
        report.error("cabling_format", "layer1_topology.json needs an 'edges' list.", cabling_rel)
    used_ports: set[tuple[str, str]] = set()
    for edge in edges or []:
        ends = [edge.get("node1"), edge.get("node2")]
        for end in ends:
            if not isinstance(end, dict):
                report.error("cabling_format", "A cable is missing node1 or node2.", cabling_rel)
                continue
            node, port = str(end.get("hostname") or "").lower(), str(end.get("interfaceName") or "")
            asset = by_node.get(node)
            if asset is None:
                report.error("cable_unknown_device", f"Cable end refers to unknown device '{node}'.", cabling_rel)
            elif port not in asset["interfaces"]:
                report.error("cable_unknown_port", f"Cable end {node}[{port}] is not an interface listed for that asset.", cabling_rel)
            if (node, port) in used_ports:
                report.error("port_reused", f"Port {node}[{port}] is used by more than one cable.", cabling_rel)
            used_ports.add((node, port))
    summary["cables"] = len(edges or [])
    if edges is not None and not edges:
        report.error("no_cables", "The cabling file lists no cables.", cabling_rel)

    # ---- requirements ----
    reqs = _load_json(root, requirements_file, report) or {}
    scopes = reqs.get("scopes") or {}
    for name, scope in scopes.items():
        if not isinstance(scope, dict):
            continue
        asset = by_id.get(scope.get("asset_id"))
        if scope.get("address") is not None:
            # A device target: an address of a network device itself (checked against the analysed interfaces at run time).
            if asset is None or asset.get("ip"):
                report.error("scope_field", f"Scope {name}: 'address' is only for a network device asset (one without a host ip).", requirements_file)
            else:
                try:
                    ipaddress.ip_address(str(scope["address"]))
                except ValueError:
                    report.error("scope_field", f"Scope {name}: invalid address {scope['address']!r}.", requirements_file)
    seen_ids: set[str] = set()
    for q in reqs.get("access") or []:
        rid = str(q.get("id") or "?")
        if rid in seen_ids:
            report.error("duplicate_requirement", f"Duplicate requirement id: {rid}", requirements_file)
        seen_ids.add(rid)
        unknown = [s for s in (q.get("sources") or []) + (q.get("destinations") or []) if s not in scopes]
        if unknown:
            report.error("unknown_scope", f"{rid}: unknown source/destination: {', '.join(unknown)}", requirements_file)
        if not q.get("sources") or not q.get("destinations"):
            report.error("requirement_field", f"{rid}: needs sources and destinations.", requirements_file)
        if q.get("expected") not in ("allow", "deny"):
            report.error("requirement_field", f"{rid}: expected must be 'allow' or 'deny'.", requirements_file)
        # Optional: what a requirement aimed at a network device itself asks (reach the device / use its management
        # service). Only these two words; anything else is an error so a typo never passes as an intent.
        if "intent" in q and q.get("intent") not in ("reach", "service"):
            report.error("requirement_field", f"{rid}: intent must be 'reach' or 'service'.", requirements_file)
        # "any" means every protocol / every port; otherwise a list.
        protocols, ports = q.get("ip_protocols"), q.get("destination_ports")
        if protocols != "any" and not (isinstance(protocols, list) and protocols
                                       and all(p in ("TCP", "UDP", "ICMP") for p in protocols)):
            report.error("requirement_field", f"{rid}: ip_protocols must be 'any' or a list of TCP/UDP/ICMP.", requirements_file)
        if ports != "any":
            if not isinstance(ports, list):
                report.error("requirement_field", f"{rid}: destination_ports must be 'any' or a list.", requirements_file)
            else:
                for port in ports:
                    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                        report.error("requirement_field", f"{rid}: invalid port {port!r}.", requirements_file)
    for q in reqs.get("services") or []:
        if q.get("asset_id") not in by_id:
            report.error("unknown_asset", f"{q.get('id', '?')}: unknown asset {q.get('asset_id')!r}.", requirements_file)
    for q in reqs.get("interfaces") or []:
        asset = by_id.get(q.get("asset_id"))
        if asset is None:
            report.error("unknown_asset", f"{q.get('id', '?')}: unknown asset {q.get('asset_id')!r}.", requirements_file)
        elif q.get("interface") not in asset["interfaces"]:
            report.error("unknown_interface", f"{q.get('id', '?')}: {q.get('interface')!r} is not listed for {asset['id']}.", requirements_file)
    summary["access_requirements"] = len(reqs.get("access") or [])
    summary["service_requirements"] = len(reqs.get("services") or [])
    summary["interface_requirements"] = len(reqs.get("interfaces") or [])

    # ---- evidence (optional: missing evidence means "unknown", never "stopped" or "down") ----
    kinds = {"services": "service_records", "interfaces": "interface_records"}
    present = {Path(str(e)).stem: str(e) for e in evidence_files}
    for kind, counter in kinds.items():
        rel = present.get(kind)
        if rel is None:
            report.warning("no_evidence", f"No {kind} evidence: those checks will be reported as unknown.")
            continue
        doc = _load_json(root, rel, report)
        records = doc.get("records") if isinstance(doc, dict) else None
        if doc is not None and not isinstance(records, list):
            report.error("evidence_format", f"{rel} needs a 'records' list.", rel)
            continue
        for rec in records or []:
            asset = by_id.get(rec.get("asset_id"))
            if asset is None:
                report.error("unknown_asset", f"Evidence refers to unknown asset {rec.get('asset_id')!r}.", rel)
            elif kind == "interfaces" and rec.get("interface") not in asset["interfaces"]:
                report.error("unknown_interface", f"Evidence interface {rec.get('interface')!r} is not listed for {asset['id']}.", rel)
            if not rec.get("observed_at"):
                report.error("evidence_field", "An evidence record has no observed_at time.", rel)
        summary[counter] = len(records or [])

    return {
        "result": "blocked" if report.has_errors else "ready",
        "summary": summary,
        "manifest": manifest_info,
        "issues": report.issues,
        "configuration_scope": _scopes(root, by_id),
        "batfish_checked": False,
        "note": "Static package check only. The configurations are read when the analysis runs.",
    }
