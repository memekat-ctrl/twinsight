"""Cable endpoints: resolve the names a package uses to the names the analysis engine uses, and check binding.

Why: the engine renames some interfaces (a Cisco ASA port with a `nameif` is known only by that name), and a layer-1
cable whose endpoint it cannot find is dropped SILENTLY (no init issue, no warning; the user-provided edge list still
echoes it). The forwarding model then has no adjacency there and flows end in INSUFFICIENT_INFO / NEIGHBOR_UNREACHABLE.

Rules:
- The uploaded package is never changed. When a translation is needed, a STAGED COPY of the network folder is written
  with only the endpoint strings in `batfish/layer1_topology.json` rewritten (same edges, same order, same count).
- An endpoint resolves by (1) the exact engine interface name, (2) the same name ignoring letter case, or (3) a UNIQUE
  match among the engine's `Declared_Names` for that device (the names the configuration declared for the interface,
  e.g. ['Ethernet0', 'inside']). Comparison is plain string equality after trimming: no punctuation stripping, no
  abbreviation expansion, no guessing. Two interfaces matching → ambiguous → blocked. No match → blocked.
- When the engine does not provide `Declared_Names`, nothing beyond exact names can be resolved, and that is said
  (`alias_available: false`); non-exact endpoints are reported as unresolvable, never assumed.
- Binding is checked against the engine's EFFECTIVE layer-1 edges (unordered pairs), one check per provided cable.
  A cable with no effective edge is accepted as `inactive` ONLY when the engine explicitly reports an endpoint as not
  active or administratively down; otherwise (both ends active, or a state the engine did not report) it is `unbound`
  and blocks the run. Nothing falls back to subnet inference.
"""
import json
import re
import shutil
from pathlib import Path
from typing import Any

INTERFACE_NAME = re.compile(r"^(?P<node>[^\[]+)\[(?P<iface>.+)\]$")


def _split(name: Any) -> tuple[str, str] | None:
    match = INTERFACE_NAME.match(str(name or ""))
    return (match["node"].lower(), match["iface"]) if match else None


def engine_interfaces(interface_rows: list[dict]) -> tuple[dict[str, dict[str, dict]], bool]:
    """{node: {canonical interface name: row}} and whether the rows carry Declared_Names at all."""
    out: dict[str, dict[str, dict]] = {}
    alias_available = False
    for row in interface_rows:
        key = _split(row.get("Interface"))
        if not key:
            continue
        if "Declared_Names" in row:
            alias_available = True
        out.setdefault(key[0], {})[key[1]] = row
    return out, alias_available


def _declared(row: dict) -> list[str]:
    names = row.get("Declared_Names")
    if isinstance(names, str):
        names = [n.strip().strip("'\"") for n in names.strip("[]").split(",")]
    return [str(n).strip() for n in (names or []) if str(n).strip()]


# FLOW: The engine may know an interface under another name than the package's cabling file uses (a Cisco ASA
# port by its nameif). A cable end is translated only on an unambiguous match; anything else is reported, not guessed.
def resolve_endpoint(node: str, iface: str, engine: dict[str, dict[str, dict]], alias_available: bool) -> dict:
    """How one cable end maps onto the engine's interface names."""
    device = str(node or "").strip().lower()
    wanted = str(iface or "").strip()
    interfaces = engine.get(device)
    if interfaces is None:
        return {"device": device, "interface": wanted, "basis": "unknown_device", "engine_name": None}
    if wanted in interfaces:
        return {"device": device, "interface": wanted, "basis": "exact", "engine_name": wanted}
    same_case = [n for n in interfaces if n.lower() == wanted.lower()]
    if len(same_case) == 1:
        return {"device": device, "interface": wanted, "basis": "case", "engine_name": same_case[0]}
    if len(same_case) > 1:
        return {"device": device, "interface": wanted, "basis": "ambiguous", "engine_name": None, "candidates": sorted(same_case)}
    if not alias_available:
        return {"device": device, "interface": wanted, "basis": "alias_unavailable", "engine_name": None,
                "known": sorted(interfaces)}
    declared = [n for n, row in interfaces.items() if any(d.lower() == wanted.lower() for d in _declared(row))]
    if len(declared) == 1:
        return {"device": device, "interface": wanted, "basis": "declared", "engine_name": declared[0]}
    if len(declared) > 1:
        return {"device": device, "interface": wanted, "basis": "ambiguous", "engine_name": None, "candidates": sorted(declared)}
    return {"device": device, "interface": wanted, "basis": "unknown", "engine_name": None, "known": sorted(interfaces)}


def resolve(edges: list[dict], interface_rows: list[dict]) -> dict[str, Any]:
    """Resolve every endpoint of every cable. Returns the translated edge list (same order and count), the
    translations made, and the problems that must block the run."""
    engine, alias_available = engine_interfaces(interface_rows)
    translations: list[dict] = []
    problems: list[dict] = []
    for edge in edges:
        for side in ("node1", "node2"):
            end = edge.get(side) or {}
            res = resolve_endpoint(end.get("hostname"), end.get("interfaceName"), engine, alias_available)
            if res["basis"] in ("case", "declared"):
                translations.append({"device": res["device"], "from": res["interface"], "to": res["engine_name"],
                                     "basis": res["basis"]})
            elif res["basis"] != "exact":
                problems.append(res)
    return {"edges": _edges_after(edges, engine, alias_available), "translations": translations,
            "problems": problems, "alias_available": alias_available}


def _edges_after(edges: list[dict], engine: dict[str, dict[str, dict]], alias_available: bool) -> list[dict]:
    """The cabling with every resolvable endpoint written as the engine names it; everything else is copied as is."""
    out = []
    for edge in edges:
        new_edge = json.loads(json.dumps(edge))
        for side in ("node1", "node2"):
            end = edge.get(side) or {}
            res = resolve_endpoint(end.get("hostname"), end.get("interfaceName"), engine, alias_available)
            if res["engine_name"] and res["basis"] != "exact":
                new_edge[side]["interfaceName"] = res["engine_name"]
        out.append(new_edge)
    return out


def problem_messages(problems: list[dict]) -> list[dict[str, str]]:
    """Gate problems, one per unresolved endpoint, naming what the engine knows for that device."""
    out = []
    for p in problems:
        where = f"Cable end {p['device']}[{p['interface']}]"
        if p["basis"] == "unknown_device":
            out.append({"code": "cable_endpoint_unknown", "message": f"{where}: the analysis has no device named {p['device']}."})
        elif p["basis"] == "ambiguous":
            out.append({"code": "cable_endpoint_ambiguous",
                        "message": f"{where} matches more than one interface of {p['device']} ({', '.join(p['candidates'])}); "
                                   "it cannot be bound without guessing. Name the interface as the analysis does."})
        elif p["basis"] == "alias_unavailable":
            out.append({"code": "cable_alias_unavailable",
                        "message": f"{where} is not an interface name the analysis uses for {p['device']} "
                                   f"({', '.join(p['known'])}), and the engine did not provide declared names to resolve it."})
        else:
            out.append({"code": "cable_endpoint_unknown",
                        "message": f"{where}: {p['device']} has no interface {p['interface']}; the analysis names its "
                                   f"interfaces {', '.join(p['known'])}."})
    return out


# FLOW: After loading, every cable is compared with the links the engine actually formed. A cable between two
# active ports that did not bind blocks the run, because the engine drops such a cable without any warning.
def binding(edges: list[dict], effective_edges: list[dict], interface_rows: list[dict]) -> dict[str, Any]:
    """Compare the (translated) cables with the engine's effective layer-1 edges, as unordered pairs."""
    engine, _ = engine_interfaces(interface_rows)
    effective: set[frozenset] = set()
    for row in effective_edges:
        a, b = _split(row.get("Interface")), _split(row.get("Remote_Interface"))
        if a and b:
            effective.add(frozenset([a, b]))
    bound, inactive, unbound = [], [], []
    for edge in edges:
        ends = [(str(edge[s]["hostname"]).lower(), str(edge[s]["interfaceName"])) for s in ("node1", "node2")]
        label = f"{ends[0][0]}[{ends[0][1]}] -- {ends[1][0]}[{ends[1][1]}]"
        if frozenset(ends) in effective:
            bound.append(label)
            continue
        states = []
        for node, iface in ends:
            row = engine.get(node, {}).get(iface)
            if row is None:
                states.append((node, iface, "unknown"))
            elif row.get("Active") is False or row.get("Admin_Up") is False:
                states.append((node, iface, "inactive"))
            else:
                states.append((node, iface, "active"))
        explained = [s for s in states if s[2] == "inactive"]
        if explained and all(s[2] in ("inactive", "active") for s in states):
            inactive.append({"cable": label, "inactive_ends": [f"{n}[{i}]" for n, i, _ in explained]})
        else:
            unknown = [f"{n}[{i}]" for n, i, st in states if st == "unknown"]
            unbound.append({"cable": label, "reason": ("the analysis reports no state for " + ", ".join(unknown))
                            if unknown else "both ends are active, yet the analysis derived no connection between them"})
    return {"bound": bound, "inactive": inactive, "unbound": unbound}


def binding_messages(result: dict[str, Any]) -> list[dict[str, str]]:
    return [{"code": "cable_unbound", "message": f"Cable {u['cable']} did not bind in the analysis: {u['reason']}. "
                                                 "Traffic across it cannot be modelled until this is resolved."}
            for u in result["unbound"]]


def stage(network_dir: Path, staging_root: Path, edges: list[dict], cabling_rel: str = "batfish/layer1_topology.json") -> Path:
    """Copy the network folder (the upload, a version, a candidate copy OR the run's prepared copy) and write the
    translated cabling file into the copy. The source is untouched: before anything is deleted, the resolved target
    must be a different folder, not nested with the source either way, and inside the run's own staging root."""
    source, root = Path(network_dir).resolve(), Path(staging_root).resolve()
    target = root / "network"
    if target == source or target in source.parents or source in target.parents:
        raise ValueError(f"Staging target {target} would overwrite or nest with its source {source}.")
    if root.name == "" or not root.parent.name == "staging":
        raise ValueError(f"Staging root {root} is not a run folder under staging/.")
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target)
    path = target / cabling_rel
    original = json.loads(path.read_text(encoding="utf-8"))
    original["edges"] = edges
    path.write_text(json.dumps(original, indent=2) + "\n", encoding="utf-8")
    return target
