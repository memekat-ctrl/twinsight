"""Interface details read from the uploaded configuration files (read-only, deterministic).

For the chat's facts: addresses, VLAN subinterfaces and their parent ports (FortiOS), access/trunk modes and
VLANs (Cisco), and interfaces shut down in the configuration. Combined with the cabling file, this says, for
example, that a host is cabled to an access port in VLAN 30 and that its gateway is a firewall's vlan30
interface. It describes the configuration as uploaded, not live state.
"""
import ipaddress
import re
from typing import Any

from app.services import config_edit

VLAN_LIST = re.compile(r"^\d{1,4}(?:-\d{1,4})?(?:,\d{1,4}(?:-\d{1,4})?)*$")


def _vlan_set(text: str) -> set[int] | None:
    """'10,20-22' -> {10, 20, 21, 22}; anything else (or an out-of-range VLAN) -> None (not understood)."""
    if not VLAN_LIST.match(text):
        return None
    vlans: set[int] = set()
    for part in text.split(","):
        low, _, high = part.partition("-")
        lo, hi = int(low), int(high or low)
        if not (1 <= lo <= hi <= 4094):
            return None
        vlans.update(range(lo, hi + 1))
    return vlans


def trunk_allowed(lines: list[str]) -> dict[str, Any]:
    """Cisco IOS 'switchport trunk allowed vlan ...' lines, applied IN ORDER, as Cisco does:
    no line = all VLANs (the default); 'all'; 'none'; a list replaces; 'add' / 'remove' change the current set;
    'except' = all but the list. Anything not understood makes the result 'unsupported', never a guess.
    Result: {"kind": "all" | "none" | "set" | "all_except" | "unsupported", "vlans": [...], "raw": [...]}"""
    kind, vlans = "all", set()
    raw = []
    for line in lines:
        rest = line.strip()[len("switchport trunk allowed vlan"):].strip()
        raw.append(rest)
        words = rest.split()
        op = words[0].lower() if words else ""
        if op == "all" and len(words) == 1:
            kind, vlans = "all", set()
        elif op == "none" and len(words) == 1:
            kind, vlans = "none", set()
        elif op in ("add", "remove", "except") and len(words) == 2 and (listed := _vlan_set(words[1])) is not None:
            if op == "except":
                kind, vlans = "all_except", listed
            elif op == "add":
                if kind == "set": vlans |= listed
                elif kind == "none": kind, vlans = "set", set(listed)
                elif kind == "all_except": vlans -= listed       # all but X, plus some of X back
                # kind "all": adding to everything changes nothing
            else:  # remove
                if kind == "set": vlans -= listed
                elif kind == "all": kind, vlans = "all_except", set(listed)
                elif kind == "all_except": vlans |= listed
                # kind "none": removing from nothing changes nothing
        elif len(words) == 1 and (listed := _vlan_set(words[0])) is not None:
            kind, vlans = "set", listed
        else:
            return {"kind": "unsupported", "vlans": [], "raw": raw}
        if kind == "set" and not vlans:
            kind = "none"
        if kind == "all_except" and not vlans:
            kind = "all"
    return {"kind": kind, "vlans": sorted(vlans), "raw": raw}


def _cidr(address: str, mask: str) -> str | None:
    try:
        return str(ipaddress.ip_interface(f"{address}/{mask}"))
    except ValueError:
        return None


def fortios_interfaces(text: str) -> dict[str, dict[str, Any]]:
    lines, _ = config_edit._lines(text)
    section = config_edit._section(lines, "system interface")
    out: dict[str, dict[str, Any]] = {}
    if not section:
        return out
    for name, (start, end) in config_edit._edits(lines, section).items():
        d: dict[str, Any] = {}
        for line in lines[start + 1:end]:
            parts = line.strip().replace('"', "").split()
            if len(parts) >= 3 and parts[0] == "set":
                key, rest = parts[1], parts[2:]
                if key == "ip" and len(rest) >= 2:
                    d["ip"] = _cidr(rest[0], rest[1])
                elif key == "vlanid":
                    d["vlan"] = int(rest[0]) if rest[0].isdigit() else None
                elif key == "interface":
                    d["parent"] = rest[0]
                elif key == "status" and rest[0] == "down":
                    d["shutdown"] = True
        out[name] = d
    return out


def cisco_interfaces(text: str) -> dict[str, dict[str, Any]]:
    lines, _ = config_edit._lines(text)
    out: dict[str, dict[str, Any]] = {}
    for line in lines:
        if not line.startswith("interface "):
            continue
        name = line[len("interface "):].strip()
        block = config_edit._interface_block(lines, name)
        d: dict[str, Any] = {}
        for raw in lines[block[0] + 1:block[1]]:
            l = raw.strip()
            if m := re.match(r"ip address (\S+) (\S+)", l):
                d["ip"] = _cidr(m.group(1), m.group(2))
            elif l.startswith("switchport mode "):
                d["mode"] = l.split()[-1]
            elif l.startswith("switchport access vlan "):
                d["access_vlan"] = int(l.split()[-1]) if l.split()[-1].isdigit() else None
            elif l.startswith("switchport trunk allowed vlan"):
                d.setdefault("_allowed_lines", []).append(l)
            elif l == "shutdown":
                d["shutdown"] = True
        if d.get("mode") == "trunk" or "_allowed_lines" in d:
            d["trunk_vlans"] = trunk_allowed(d.pop("_allowed_lines", []))
        out[name] = d
    return out


def _trunk_text(t: dict[str, Any]) -> str:
    vl = ",".join(map(str, t["vlans"]))
    return {"all": "all VLANs" + ("" if t["raw"] else " (no allowed list in the configuration: the default)"),
            "none": "no VLANs allowed", "set": f"allowed VLANs {vl}", "all_except": f"all VLANs except {vl}",
            "unsupported": f"allowed VLANs could not be read (unsupported syntax: {'; '.join(t['raw'])})"}[t["kind"]]


def interface_lines(package, assets: list[dict]) -> list[str]:
    """One line per interface, joined with its cable and, for hosts, the switch port VLAN and the gateway."""
    details: dict[tuple[str, str], dict[str, Any]] = {}
    names = {}
    for a in assets:
        node = str(a["batfish_node"]).lower()
        names[node] = a.get("display_name", a["id"])
        try:
            text = package.path(a["config_file"]).read_text(encoding="utf-8")
        except (OSError, KeyError):
            continue
        parsed = fortios_interfaces(text) if config_edit.is_fortios(text) else cisco_interfaces(text)
        for iface, d in parsed.items():
            details[(node, iface)] = d
    cable: dict[tuple[str, str], tuple[str, str]] = {}
    try:
        edges = package.json_file(str(package.network_dir.relative_to(package.root) / "batfish" / "layer1_topology.json")).get("edges") or []
    except Exception:
        edges = []
    for e in edges:
        a = (str(e["node1"]["hostname"]).lower(), e["node1"]["interfaceName"])
        b = (str(e["node2"]["hostname"]).lower(), e["node2"]["interfaceName"])
        cable[a], cable[b] = b, a
    by_ip = {str(ipaddress.ip_interface(d["ip"]).ip): k for k, d in details.items() if d.get("ip")}

    def describe(d: dict[str, Any]) -> list[str]:
        parts = []
        if d.get("vlan") is not None:
            parts.append(f"VLAN {d['vlan']} subinterface" + (f" on {d['parent']}" if d.get("parent") else ""))
        if d.get("mode") == "access":
            parts.append("access port" + (f", VLAN {d['access_vlan']}" if d.get("access_vlan") is not None else ""))
        elif d.get("mode") == "trunk":
            parts.append(f"trunk, {_trunk_text(d.get('trunk_vlans') or trunk_allowed([]))}")
        if d.get("ip"):
            parts.append(d["ip"])
        if d.get("shutdown"):
            parts.append("SHUT DOWN in the configuration")
        return parts

    lines = []
    for a in assets:
        node = str(a["batfish_node"]).lower()
        for iface in a.get("interfaces", []):
            d = details.get((node, iface), {})
            parts = describe(d)
            peer = cable.get((node, iface))
            if d.get("vlan") is not None and d.get("parent"):
                pass  # a VLAN subinterface has no cable of its own: it is carried on its parent port
            elif peer:
                peer_parts = [p for p in describe(details.get(peer, {})) if "VLAN" in p or "trunk" in p or "access port" in p]
                parts.append(f"cabled to {names.get(peer[0], peer[0])} {peer[1]}" + (f" ({'; '.join(peer_parts)})" if peer_parts else ""))
            else:
                parts.append("no cable listed in the package")
            if a.get("gateway") and a.get("ip"):
                owner = by_ip.get(str(a["gateway"]))
                parts.append(f"gateway {a['gateway']}" + (f" ({names.get(owner[0], owner[0])} {owner[1]})" if owner else ""))
            lines.append(f"- {names.get(node, node)} {iface}: {'; '.join(parts)}")
    return lines


def interface_owners(package, assets: list[dict]) -> dict[str, str]:
    """Configured address -> "DEVICE interface", read from the uploaded configuration files. Only addresses that
    really appear on an interface are named; anything else is left alone, never guessed."""
    owners: dict[str, str] = {}
    for a in assets:
        try:
            text = package.path(a["config_file"]).read_text(encoding="utf-8")
        except (OSError, KeyError):
            continue
        parsed = fortios_interfaces(text) if config_edit.is_fortios(text) else cisco_interfaces(text)
        for iface, d in parsed.items():
            if d.get("ip"):
                owners[str(ipaddress.ip_interface(d["ip"]).ip)] = f"{a.get('display_name', a['id'])} {iface}"
    return owners
