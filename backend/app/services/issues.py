"""W2 — issue tracking across working-twin versions.

Each finding gets a stable, generic ISSUE KEY taken from its own evidence (type, device, and the specific interface,
trunk, route network, policy, flow or recorded item). Nothing here knows any scenario.

A version's issue statuses come from that version's LATEST analysis attempt only:
- queued / running  -> "updating": no statuses;
- failed / blocked  -> "verification unavailable": no statuses;
- never analysed    -> "not analysed": no statuses.
An older successful analysis is never used instead.

Statuses are carried along the version's ancestry (v0 -> ... -> this version), so rollback and branches work:
- open            the issue is in this version's findings (first seen in v0, or "revealed after applying vN");
- reopened        it was closed in an earlier version and is present again;
- closed          it is gone AND this version's own evidence confirms that specific resolution;
- not_confirmed   it is gone but the resolution cannot be proven (hidden, untested, unknown, unreadable ...);
- projected       a service is only ASSUMED running: "projected as resolved; pending fresh evidence".
Disappearing from the findings is never enough to close an issue.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import AnalysisRun, Asset, Finding, Requirement, RequirementResult, Snapshot, TwinVersion
from app.services import config_edit
from app.services.hygiene import broad_cisco_lines, broad_fortios_policies
from app.services.interface_facts import cisco_interfaces, fortios_interfaces
from app.services.network_facts import as_int, parse_vlans
from app.services.parse_gate import ACCEPTED_FILE_STATUSES
from app.services.requirements_check import SUCCESS

# ---------------------------------------------------------------- normalisation (generic, no scenario names)
ABBREVIATIONS = {"gi": "gigabitethernet", "gig": "gigabitethernet", "ge": "gigabitethernet",
                 "fa": "fastethernet", "te": "tengigabitethernet", "ten": "tengigabitethernet",
                 "eth": "ethernet", "et": "ethernet", "e": "ethernet", "po": "port-channel",
                 "lo": "loopback", "vl": "vlan", "tu": "tunnel", "mgmt": "management"}
IFACE = re.compile(r"^(?P<prefix>[a-z][a-z\-]*?)\s*(?P<number>\d[\d/.:]*)$")


def norm_device(name: Any) -> str:
    return str(name or "").strip().lower()


def norm_iface(name: Any) -> str:
    """'Gi0/2', 'gi 0/2' and 'GigabitEthernet0/2' are the same interface. Unknown prefixes stay as written."""
    text = str(name or "").strip().lower()
    match = IFACE.match(text)
    if not match:
        return text
    prefix = ABBREVIATIONS.get(match["prefix"], match["prefix"])
    return f"{prefix}{match['number']}"


def norm_network(value: Any) -> str:
    try:
        return str(ipaddress.ip_network(str(value), strict=False))
    except ValueError:
        return str(value or "").strip().lower()


def _flow_id(flow: dict) -> str:
    port = flow.get("port")
    return (f"{flow.get('src')}>{flow.get('dst')}/{str(flow.get('protocol') or '').upper()}/"
            f"{'' if port is None else port}@{flow.get('start') or ''}")


def same_flow(a: dict, b: dict) -> bool:
    """Exact flow: same src, dst, protocol and port, and the same start when both record one."""
    if (str(a.get("src")), str(a.get("dst")), str(a.get("protocol") or "").upper(), str(a.get("port"))) != \
            (str(b.get("src")), str(b.get("dst")), str(b.get("protocol") or "").upper(), str(b.get("port"))):
        return False
    return not (a.get("start") and b.get("start")) or str(a["start"]) == str(b["start"])


# ---------------------------------------------------------------- the per-version view the rules read
@dataclass
class VersionView:
    """Everything one version's latest completed analysis says, plus its own package."""
    number: int
    version_id: int | None = None
    candidate_id: int | None = None
    run_id: int | None = None
    findings: list[dict] = field(default_factory=list)       # {id, type, title, summary, node, evidence, ...}
    results: dict[str, dict] = field(default_factory=dict)   # requirement code -> {status, coverage, detail, kind}
    interfaces: list[dict] | None = None                     # run.config_facts["interfaces"]; None = not recorded
    file_status: list[dict] = field(default_factory=list)    # fileParseStatus rows of this run
    config_for: Callable[[str], tuple[str | None, str | None]] = lambda node: (None, None)  # node -> (relative path, text)


# ---------------------------------------------------------------- issue keys
def issue_key(f: dict) -> tuple[str, dict]:
    """(key, subject): the subject holds what the confirmation rule needs, all from the finding's own evidence."""
    t, ev, node = f["type"], f.get("evidence") or {}, norm_device(f.get("node"))
    codes = list(ev.get("requirement_codes") or [])
    if t == "port_shutdown" and ev.get("shutdown_interface"):
        s = ev["shutdown_interface"]
        dev, iface = norm_device(s.get("node")), str(s.get("interface"))
        return f"shutdown|{dev}|{norm_iface(iface)}", {"device": dev, "interface": iface}
    if t == "missing_vlan" and ev.get("missing_vlan"):
        m = ev["missing_vlan"]
        trunks = []
        for name in (m.get("trunks") or {}):
            dev, _, iface = str(name).partition(" ")
            trunks.append((norm_device(dev), iface))
        trunks.sort(key=lambda t: (t[0], norm_iface(t[1])))
        switch = trunks[0][0] if trunks else node
        trunk_text = ",".join(f"{d}:{norm_iface(i)}" for d, i in trunks)
        return (f"vlan|{switch}|{trunk_text}|{m.get('vlan')}",
                {"device": switch, "trunks": trunks, "vlan": m.get("vlan"), "gateway": m.get("gateway"),
                 "gateway_interface": m.get("gateway_interface"), "switch_port": m.get("switch_port"),
                 "hosts": [h.get("ip") for h in (m.get("hosts") or []) if h.get("ip")], "sources": list(ev.get("sources") or [])})
    if t == "policy_order_concern" and ev.get("policy_order"):
        p = ev["policy_order"]
        fw = norm_device(p.get("firewall") or node)
        return (f"policy_order|{fw}|{p.get('effective_policy')}|{p.get('later_policy')}|{p.get('expected')}",
                {"device": fw, "effective": str(p.get("effective_policy")), "later": str(p.get("later_policy")),
                 "expected": p.get("expected"), "flows": list(p.get("flows") or [])})
    if t == "policy_order_blocks_access" and ev.get("policy_order"):
        p = ev["policy_order"]
        fw = norm_device(p.get("firewall") or (ev.get("decision_point") or {}).get("node") or node)
        x, y = str(p.get("effective_policy")).strip(), str(p.get("later_policy")).strip()
        records = [r for r in (p.get("flows") or []) if r.get("src") and r.get("code")]
        flows = ([(r["code"], {k: r.get(k) for k in ("src", "dst", "protocol", "port", "start")}) for r in records]
                 or [(c, ev.get("flow") or {}) for c in codes])
        return (f"policy_order_block|{fw}|{x}|{y}",
                {"device": fw, "policy_id": x, "later": y, "expected": "allow", "flows": flows,
                 "static_flows": list(p.get("flows") or [])})
    if t == "missing_route" and ev.get("missing_route"):
        m = ev["missing_route"]
        dev, network = norm_device(m.get("node")), norm_network(m.get("network"))
        return f"route|{dev}|{network}", {"device": dev, "network": network}
    if t == "policy_deny" and (ev.get("policy") or {}).get("policy_id"):
        dev = norm_device((ev.get("decision_point") or {}).get("node") or node)
        pid = str(ev["policy"]["policy_id"]).strip()
        return f"policy_deny|{dev}|{pid}", {"device": dev, "policy_id": pid,
                                            "flows": [(c, ev.get("flow") or {}) for c in codes]}
    if t in ("no_policy_permits", "connectivity_failure", "policy_deny"):
        flow = ev.get("flow") or {}
        prefix = "no_permit" if t == "no_policy_permits" else "flow"
        where = norm_device((ev.get("decision_point") or {}).get("node") or node) if t == "no_policy_permits" else ""
        code = codes[0] if codes else ""
        return f"{prefix}|{where}|{code}|{_flow_id(flow)}", {"device": where or node, "flows": [(code, flow)]}
    if t == "excess_access":
        violations = ev.get("violations") or []
        policy = (violations[0].get("policy") or {}) if violations else {}
        flows = [(v.get("code"), fl) for v in violations for fl in v.get("flows") or []]
        if f.get("grouping_key") and policy.get("policy_id"):
            return f"forbidden|{node}|{str(policy['policy_id']).strip()}", {"device": node, "flows": flows, "policy_id": str(policy["policy_id"]).strip()}
        return f"forbidden||{','.join(sorted(codes))}", {"device": node, "flows": flows}
    if t == "broad_rule":
        policy = ev.get("policy") or {}
        if policy.get("policy_id"):
            return f"broad|{node}|policy:{policy['policy_id']}", {"device": node, "policy_id": str(policy["policy_id"])}
        line = " ".join(str(ev.get("line") or "").lower().split())
        return f"broad|{node}|line:{line}", {"device": node, "line": line}
    if t in ("service_stopped", "interface_recorded_down"):
        code = codes[0] if codes else ""
        record = ev.get("record") or {}
        subject = {"device": node, "code": code, "observed_at": record.get("observed_at"),
                   "interface": f.get("target_interface")}
        what = norm_iface(f.get("target_interface")) if t == "interface_recorded_down" and f.get("target_interface") \
            else code
        return f"{'service' if t == 'service_stopped' else 'recorded_down'}|{node}|{what}", subject
    return f"other|{t}|{node}|{','.join(codes)}", {"device": node}


# ---------------------------------------------------------------- confirmation rules (this version's own evidence)
CLOSED, PROJECTED, NOT_CONFIRMED = "closed", "projected", "not_confirmed"


def _verdict(state: str, evidence: list[str] | str) -> tuple[str, list[str]]:
    return state, evidence if isinstance(evidence, list) else [evidence]


def _upper(name: str) -> str:
    return str(name).upper()


def _iface_row(view: VersionView, device: str, iface: str) -> dict | None:
    for row in view.interfaces or []:
        if norm_device(row.get("node")) == device and norm_iface(row.get("interface")) == norm_iface(iface):
            return row
    return None


def _config_interfaces(text: str) -> dict[str, dict]:
    parsed = fortios_interfaces(text) if config_edit.is_fortios(text) else cisco_interfaces(text)
    return {norm_iface(name): d for name, d in parsed.items()}


def _file_parsed(view: VersionView, rel: str | None) -> tuple[bool, str | None]:
    """The device's configuration file was read by this analysis (same accepted statuses as the parse gate).

    A completed analysis has passed the parse check, which already requires every configuration file to be read;
    when this run's own file status for the device is found, it must also be an accepted status."""
    if not rel:
        return False, "Its configuration file is not listed in this version's package."
    target = rel.replace("\\", "/").strip("/")

    def name(row: dict) -> str:
        return str(row.get("File_Name", "")).replace("\\", "/").strip("/")

    rows = [r for r in view.file_status if name(r) and (name(r) == target or target.endswith("/" + name(r))
                                                         or name(r).endswith("/" + target))]
    if not rows:
        base = PurePosixPath(target).name
        same = [r for r in view.file_status if PurePosixPath(name(r)).name == base]
        rows = same if len(same) == 1 else []
    for row in rows:
        status = str(row.get("Status", ""))
        if status not in ACCEPTED_FILE_STATUSES:
            return False, f"Its configuration file was not read successfully (status {status})."
    return True, None


def _confirm_shutdown(subject: dict, view: VersionView) -> tuple[str, list[str]]:
    device, iface = subject["device"], subject["interface"]
    label = f"{_upper(device)} {iface}"
    if view.interfaces is None:
        return _verdict(NOT_CONFIRMED, "This version's analysis did not record interface states. Run the analysis "
                                       "again to confirm the interface.")
    row = _iface_row(view, device, iface)
    if row is None:
        return _verdict(NOT_CONFIRMED, f"{label} was not found in this version's analysis.")
    rel, text = view.config_for(device)
    ok, problem = _file_parsed(view, rel)
    if not ok:
        return _verdict(NOT_CONFIRMED, f"{label}: {problem}")
    if text is None:
        return _verdict(NOT_CONFIRMED, f"{label}: the configuration file could not be read.")
    entry = _config_interfaces(text).get(norm_iface(iface))
    if entry is None:
        return _verdict(NOT_CONFIRMED, f"{label} was not found in this version's configuration.")
    if row.get("admin_up") is not True:
        return _verdict(NOT_CONFIRMED, f"{label} is not confirmed administratively enabled "
                                       f"(analysed admin state: {row.get('admin_up')}).")
    if entry.get("shutdown"):
        return _verdict(NOT_CONFIRMED, f"{label} is still shut down in this version's configuration.")
    return _verdict(CLOSED, [f"{label} is administratively enabled in this version's analysis.",
                             f"{label} has no shutdown setting in this version's configuration."])


def _vlan_allowed(trunk: dict) -> bool | None:
    kind, vlans = trunk.get("kind"), set(trunk.get("vlans") or [])
    return {"all": lambda v: True, "none": lambda v: False, "set": lambda v: v in vlans,
            "all_except": lambda v: v not in vlans}.get(kind, lambda v: None)


def _confirm_vlan_ends(subject: dict, view: VersionView) -> tuple[str, list[str]] | None:
    """The other affected ends of a VLAN gap (Phase 3 findings record them): the gateway interface, checked by its own
    role (encapsulation VLAN or SVI), and the host access port still in the VLAN. None = nothing to add."""
    vlan, evidence = subject.get("vlan"), []
    gw, gw_iface = subject.get("gateway"), subject.get("gateway_interface")
    if gw and gw_iface:
        row = _iface_row(view, norm_device(gw), gw_iface)
        if row is None or "encapsulation_vlan" not in row:
            return _verdict(NOT_CONFIRMED, f"The gateway {_upper(gw)} {gw_iface} could not be confirmed in this version's analysis.")
        if not (as_int(row.get("encapsulation_vlan")) == int(vlan) or str(gw_iface).lower() == f"vlan{vlan}"):
            return _verdict(NOT_CONFIRMED, f"{_upper(gw)} {gw_iface} no longer terminates VLAN {vlan} in this version's analysis.")
        evidence.append(f"Gateway {_upper(gw)} {gw_iface} still terminates VLAN {vlan}.")
    sp = subject.get("switch_port")
    if sp and len(sp) == 2:
        row = _iface_row(view, norm_device(sp[0]), sp[1])
        if row is None:
            return _verdict(NOT_CONFIRMED, f"The access port {_upper(sp[0])} {sp[1]} was not found in this version's analysis.")
        if as_int(row.get("access_vlan")) != int(vlan):
            return _verdict(NOT_CONFIRMED, f"{_upper(sp[0])} {sp[1]} is no longer an access port in VLAN {vlan}.")
        evidence.append(f"Access port {_upper(sp[0])} {sp[1]} is still in VLAN {vlan}.")
    return (CLOSED, evidence) if evidence else None


def _confirm_vlan(subject: dict, view: VersionView) -> tuple[str, list[str]]:
    vlan, trunks = subject.get("vlan"), subject.get("trunks") or []
    if vlan is None or not trunks:
        return _verdict(NOT_CONFIRMED, "The original issue did not identify the trunk to check.")
    if view.interfaces is None:
        return _verdict(NOT_CONFIRMED, "This version's analysis did not record interface states. Run the analysis "
                                       "again to confirm the trunk.")
    evidence = []
    for device, iface in trunks:
        label = f"{_upper(device)} {iface}"
        row = _iface_row(view, device, iface)
        if row is None:
            return _verdict(NOT_CONFIRMED, f"Trunk {label} was not found in this version's analysis.")
        if str(row.get("switchport_mode") or "").upper() != "TRUNK":
            return _verdict(NOT_CONFIRMED, f"{label} is no longer analysed as a trunk "
                                           f"(mode {row.get('switchport_mode')}).")
        if int(vlan) not in parse_vlans(row.get("allowed_vlans")):
            return _verdict(NOT_CONFIRMED, f"VLAN {vlan} is not allowed on trunk {label} in this version's analysis.")
        rel, text = view.config_for(device)
        ok, problem = _file_parsed(view, rel)
        if not ok:
            return _verdict(NOT_CONFIRMED, f"{label}: {problem}")
        if text is None:
            return _verdict(NOT_CONFIRMED, f"{label}: the configuration file could not be read.")
        entry = _config_interfaces(text).get(norm_iface(iface))
        if entry is None:
            return _verdict(NOT_CONFIRMED, f"Trunk {label} was not found in this version's configuration.")
        trunk = entry.get("trunk_vlans")
        if not trunk or trunk.get("kind") == "unsupported":
            return _verdict(NOT_CONFIRMED, f"The allowed VLANs on {label} could not be read from the configuration.")
        if _vlan_allowed(trunk)(int(vlan)) is not True:
            return _verdict(NOT_CONFIRMED, f"VLAN {vlan} is still not allowed on {label} in the configuration.")
        evidence.append(f"VLAN {vlan} is allowed on trunk {label} in this version's analysis and configuration.")
    return _verdict(CLOSED, evidence)


STATIC_FORTIOS_DST = re.compile(r"^set\s+dst\s+(?P<a>\S+)(?:\s+(?P<m>\S+))?$")


def static_routes(text: str) -> list[dict]:
    """Static routes written in a configuration (FortiOS 'config router static', Cisco 'ip route').

    Returns [{"network": "a.b.c.d/n" | None, "enabled": bool, "line": ...}]. A route that cannot be read has
    network None. Cisco VRF routes are not the device's main table and are left out."""
    routes: list[dict] = []
    if config_edit.is_fortios(text):
        lines, _ = config_edit._lines(text)
        section = config_edit._section(lines, "router static")
        if not section:
            return routes
        for name, (start, end) in config_edit._edits(lines, section).items():
            network, enabled = None, True
            for raw in lines[start + 1:end]:
                line = " ".join(raw.replace('"', "").split())
                if m := STATIC_FORTIOS_DST.match(line):
                    try:
                        address = m["a"] if m["m"] is None else f"{m['a']}/{m['m']}"
                        network = str(ipaddress.ip_network(address, strict=False))
                    except ValueError:
                        network = None
                elif line in ("set status disable", "set blackhole enable"):
                    enabled = False
            routes.append({"network": network, "enabled": enabled, "line": f"edit {name}"})
        return routes
    for raw in text.splitlines():
        line = " ".join(raw.split())
        if not line.startswith("ip route ") or raw.startswith(" "):
            continue
        words = line.split()
        if len(words) < 4 or words[2] == "vrf":
            continue
        try:
            network = str(ipaddress.ip_network(f"{words[2]}/{words[3]}", strict=False))
        except ValueError:
            network = None
        routes.append({"network": network, "enabled": "Null0" not in words[4:5], "line": line})
    return routes


def _confirm_route(subject: dict, view: VersionView) -> tuple[str, list[str]]:
    device, network = subject["device"], subject["network"]
    rel, text = view.config_for(device)
    ok, problem = _file_parsed(view, rel)
    if not ok:
        return _verdict(NOT_CONFIRMED, f"{_upper(device)}: {problem}")
    if text is None:
        return _verdict(NOT_CONFIRMED, f"{_upper(device)}: the configuration file could not be read.")
    try:
        target = ipaddress.ip_network(network)
    except ValueError:
        return _verdict(NOT_CONFIRMED, f"The original network {network} could not be read.")
    routes = static_routes(text)
    exact = [r for r in routes if r["network"] == str(target) and r["enabled"]]
    if exact:
        return _verdict(CLOSED, f"{_upper(device)} has a static route to exactly {target} in this version's "
                                "configuration.")
    partial = [r["network"] for r in routes if r["network"] and r["enabled"] and r["network"] != str(target)
               and ipaddress.ip_network(r["network"]).version == target.version
               and ipaddress.ip_network(r["network"]).overlaps(target)]
    if partial:
        return _verdict(NOT_CONFIRMED, f"{_upper(device)} has no static route to exactly {target}; only "
                                       f"{', '.join(sorted(partial))}, which does not match the original network.")
    return _verdict(NOT_CONFIRMED, f"{_upper(device)} has no static route to {target} in this version's configuration.")


def _tested(view: VersionView, code: str, flow: dict) -> tuple[list[dict] | None, str]:
    """This version's tests of exactly this flow for this requirement (None and a reason when there are none)."""
    result = view.results.get(code)
    if result is None:
        return None, f"{code} was not checked in this version's analysis."
    tested = [f for f in (result.get("detail") or {}).get("flows") or [] if same_flow(f, flow)]
    tested = [f for f in tested if f.get("dispositions") and not f.get("query_error")]
    if not tested:
        return None, (f"The exact flow {flow.get('src')} → {flow.get('dst')} {str(flow.get('protocol') or '').upper()}"
                      f"/{flow.get('port')} was not tested for {code} in this version's analysis "
                      f"({code} is {result['status']}).")
    return tested, ""


def _flow_text(code: str, flow: dict) -> str:
    return f"{code}: {flow.get('src')} → {flow.get('dst')} {str(flow.get('protocol') or '').upper()}/{flow.get('port')}"


def _confirm_flows(subject: dict, view: VersionView) -> tuple[str, list[str]]:
    """Required traffic: every recorded flow of the issue is now tested and accepted (Traffic allowed)."""
    flows = subject.get("flows") or []
    if not flows:
        return _verdict(NOT_CONFIRMED, "The original issue did not record its flow.")
    evidence = []
    for code, flow in flows:
        tested, reason = _tested(view, code, flow)
        if tested is None:
            return _verdict(NOT_CONFIRMED, reason)
        if any(set(f["dispositions"]) != {"ACCEPTED"} for f in tested):
            outcome = ", ".join(sorted({d for f in tested for d in f["dispositions"]}))
            return _verdict(NOT_CONFIRMED, f"{_flow_text(code, flow)} is still not accepted ({outcome}).")
        evidence.append(f"{_flow_text(code, flow)} is now accepted in this version's analysis (Traffic allowed).")
    return _verdict(CLOSED, evidence)


def _confirm_forbidden(subject: dict, view: VersionView) -> tuple[str, list[str]]:
    """Forbidden traffic: every recorded violating flow is now tested and none of it gets through."""
    flows = subject.get("flows") or []
    if not flows:
        return _verdict(NOT_CONFIRMED, "The original issue did not record the forbidden flows.")
    evidence = []
    for code, flow in flows:
        tested, reason = _tested(view, code, flow)
        if tested is None:
            return _verdict(NOT_CONFIRMED, reason)
        through = sorted({d for f in tested for d in f["dispositions"] if d in SUCCESS})
        if through:
            return _verdict(NOT_CONFIRMED, f"{_flow_text(code, flow)} still gets through ({', '.join(through)}).")
        evidence.append(f"{_flow_text(code, flow)} is now stopped in this version's analysis (Traffic blocked).")
    return _verdict(CLOSED, evidence)


def _confirm_broad(subject: dict, view: VersionView) -> tuple[str, list[str]]:
    device = subject["device"]
    rel, text = view.config_for(device)
    ok, problem = _file_parsed(view, rel)
    if not ok:
        return _verdict(NOT_CONFIRMED, f"{_upper(device)}: {problem}")
    if text is None:
        return _verdict(NOT_CONFIRMED, f"{_upper(device)}: the configuration file could not be read.")
    if subject.get("policy_id"):
        pid = subject["policy_id"]
        if any(str(p["policy_id"]) == pid for p in broad_fortios_policies(text)):
            return _verdict(NOT_CONFIRMED, f"Policy {pid} on {_upper(device)} still accepts everything.")
        present = pid in config_edit.fortios_names(text, "firewall policy")
        return _verdict(CLOSED, f"Policy {pid} on {_upper(device)} " +
                        ("no longer accepts everything" if present else "is no longer in the configuration") +
                        " in this version's configuration.")
    lines = {" ".join(line.lower().split()) for line in broad_cisco_lines(text)}
    if subject.get("line") in lines:
        return _verdict(NOT_CONFIRMED, f"{_upper(device)} still has the line permitting any IP traffic.")
    return _verdict(CLOSED, f"{_upper(device)} no longer has the line permitting any IP traffic.")


def _parse_time(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _confirm_recorded(subject: dict, view: VersionView, *, service: bool) -> tuple[str, list[str]]:
    code = subject.get("code")
    result = view.results.get(code)
    if result is None:
        return _verdict(NOT_CONFIRMED, f"{code} was not checked in this version's analysis.")
    detail = result.get("detail") or {}
    if result["coverage"] == "projected":
        original = detail.get("original_record") or {}
        recorded = (original.get("state") if service
                    else f"admin {original.get('admin_state')}, oper {original.get('oper_state')}")
        return _verdict(PROJECTED, [f"{code}: projected as {'running' if service else 'restored (admin up, oper up)'} in "
                                    "Simulation Lab; pending fresh evidence.",
                                    f"Recorded observation (unchanged): {recorded} at "
                                    f"{original.get('observed_at')} (source: {original.get('source')})."])
    if result["status"] != "pass":
        return _verdict(NOT_CONFIRMED, f"{code} is {result['status']} in this version's analysis.")
    record = detail.get("record") or {}
    new, old = _parse_time(record.get("observed_at")), _parse_time(subject.get("observed_at"))
    try:
        newer = new is not None and old is not None and new > old
    except TypeError:  # one time has a zone and the other does not: cannot be compared safely
        newer = False
    if not newer:
        return _verdict(NOT_CONFIRMED, f"{code}: no newer recorded observation than {subject.get('observed_at')}.")
    what = "running" if service else "up"
    return _verdict(CLOSED, f"{code}: a newer recorded observation ({record.get('observed_at')}, source "
                            f"{record.get('source')}) shows it {what}.")


def _disabled(ev: dict, pid: str) -> bool:
    return ev["verdicts"].get(pid) is False and pid not in [str(m["id"]) for m in ev["matched"]]


# The state of a policy-order concern in ONE version, from a supported static re-evaluation of that version's own
# configuration (generic: no policy, device or requirement is named here):
#   later_contradicts      a policy after the first match still contradicts the requirement (the original concern);
#   effective_contradicts  the contradicting policy is now the FIRST match: a transition, still not resolved;
#   resolved               for every recorded flow the contradiction is gone: the later policy no longer matches
#                          (absent, disabled, narrowed) or it matches with an action that agrees with the requirement,
#                          whether it is now first or still later;
#   not_determined         the re-evaluation was not possible (unreadable configuration, unsupported construct,
#                          no recorded flows): never closed on disappearance alone.
CONCERN_STATES = ("later_contradicts", "effective_contradicts", "resolved", "not_determined")


def policy_order_state(subject: dict, view: VersionView) -> tuple[str, str, list[str]]:
    """(status, concern_state, evidence) for a policy-order concern in this version."""
    from app.services.masked import evaluate_policy_order
    device, flows = subject.get("device"), subject.get("flows") or []
    if not device or not flows:
        return NOT_CONFIRMED, "not_determined", ["The original concern did not record the flows to re-evaluate."]
    rel, text = view.config_for(device)
    ok, problem = _file_parsed(view, rel)
    if not ok:
        return NOT_CONFIRMED, "not_determined", [f"{_upper(device)}: {problem}"]
    if text is None:
        return NOT_CONFIRMED, "not_determined", [f"The configuration of {_upper(device)} could not be read in this version."]
    later = str(subject.get("later"))
    expected = subject.get("expected") or "allow"
    contradicting = {"allow": "deny", "deny": "accept"}.get(expected)
    wording = {"accept": "allow", "deny": "deny"}
    resolved, effective_bad, later_bad = [], [], []
    for f in flows:
        name = f.get("text") or "the flow"
        ev = evaluate_policy_order(text, f, f.get("in_iface"), f.get("out_iface"), expected)
        if ev["state"] != "determined":
            return NOT_CONFIRMED, "not_determined", [f"{_upper(device)}: static re-evaluation of {name} was not possible ({ev['note']})."]
        verdict = ev["verdicts"].get(later, "absent")
        if verdict is None:
            return NOT_CONFIRMED, "not_determined", [f"Policy {later} could not be evaluated statically for {name} (unsupported "
                                                     "construct); its disappearance from the concern is not proof."]
        if verdict is True:
            action = next((m["action"] for m in ev["matched"] if str(m["id"]) == later), None)
            first = str(ev.get("effective")) == later
            if action == contradicting:
                (effective_bad if first else later_bad).append(
                    f"Policy {later} is now the FIRST policy matching {name} and would {wording.get(action, action)} it, contradicting "
                    "the requirement: the concern has become the effective rule, not a resolution. Whether the traffic reaches this "
                    "firewall is decided by the analysis, shown separately." if first else
                    f"Policy {later} still matches {name} after the effective policy {ev['effective']} and would "
                    f"{wording.get(action, action)} it, contradicting the requirement.")
            else:
                resolved.append(f"{name}: policy {later} now matches as the {'first' if first else 'a later'} policy with action "
                                f"{wording.get(action, action)}, which agrees with the requirement ({expected}).")
        else:
            state_text = "absent from the configuration" if verdict == "absent" else "disabled or a definite non-match"
            resolved.append(f"{name}: first match is policy {ev['effective'] or 'none (implicit deny)'}; policy {later} is "
                            f"{state_text} for this flow.")
    if effective_bad:
        return NOT_CONFIRMED, "effective_contradicts", effective_bad + later_bad
    if later_bad:
        return NOT_CONFIRMED, "later_contradicts", later_bad
    return CLOSED, "resolved", resolved


def _confirm_policy_order(subject: dict, view: VersionView) -> tuple[str, list[str]]:
    """Closed only when a SUPPORTED static re-evaluation of this version's configuration shows the contradiction is gone
    for every recorded flow; unsupported or unreadable evidence is Not confirmed."""
    status, _state, evidence = policy_order_state(subject, view)
    return _verdict(status, evidence)


def _order_note(subject: dict, view: VersionView) -> list[str]:
    """What this version's configuration says about the two policies — context for the flow re-test, never a verdict."""
    from app.services.masked import evaluate_policy_order
    device, flows = subject.get("device"), subject.get("static_flows") or []
    x, y = str(subject.get("policy_id")), str(subject.get("later"))
    if not device or not flows:
        return []
    rel, text = view.config_for(device)
    ok, _problem = _file_parsed(view, rel)
    if not ok or text is None:
        return [f"{_upper(device)}: the configuration could not be re-read in this version, so the policy order is not re-evaluated."]
    f = flows[0]
    ev = evaluate_policy_order(text, f, f.get("in_iface"), f.get("out_iface"), "allow")
    if ev["state"] != "determined":
        return [f"{_upper(device)}: the policy order could not be re-evaluated statically for {f.get('text') or 'the flow'} ({ev['note']})."]
    first = str(ev.get("effective")) if ev.get("effective") is not None else None
    if first == y:
        return [f"{_upper(device)}: policy {y} is now the first policy matching {f.get('text') or 'the flow'} (static re-evaluation)."]
    if first == x:
        return [f"{_upper(device)}: policy {x} is still the first policy matching {f.get('text') or 'the flow'} (static re-evaluation)."]
    return [f"{_upper(device)}: the first policy matching {f.get('text') or 'the flow'} is now "
            f"{'policy ' + first if first else 'none (implicit deny)'} (static re-evaluation)."]


def _confirm_order_block(subject: dict, view: VersionView) -> tuple[str, list[str]]:
    """Closed ONLY when every affected requirement's recorded flow is re-tested in this version and accepted — the same
    rule as any blocked-access issue. A changed policy order on its own closes nothing: if another fault still blocks the
    traffic the re-test shows it, and an untested or unknown result is Not confirmed. The static order is added as a note."""
    status, evidence = _confirm_flows(subject, view)
    return status, _order_note(subject, view) + evidence


def confirm(issue_type: str, subject: dict, view: VersionView) -> tuple[str, list[str]]:
    if issue_type == "port_shutdown":
        return _confirm_shutdown(subject, view)
    if issue_type == "missing_vlan":
        state, evidence = _confirm_vlan(subject, view)
        if state != CLOSED:
            return state, evidence
        ends = _confirm_vlan_ends(subject, view)
        if ends is None:
            return state, evidence
        return (ends[0], evidence + ends[1]) if ends[0] == CLOSED else ends
    if issue_type == "policy_order_concern":
        return _confirm_policy_order(subject, view)
    if issue_type == "missing_route":
        return _confirm_route(subject, view)
    if issue_type in ("policy_deny", "no_policy_permits", "connectivity_failure"):
        return _confirm_flows(subject, view)
    if issue_type == "policy_order_blocks_access":
        return _confirm_order_block(subject, view)
    if issue_type == "excess_access":
        return _confirm_forbidden(subject, view)
    if issue_type == "broad_rule":
        return _confirm_broad(subject, view)
    if issue_type == "service_stopped":
        return _confirm_recorded(subject, view, service=True)
    if issue_type == "interface_recorded_down":
        return _confirm_recorded(subject, view, service=False)
    return _verdict(NOT_CONFIRMED, "There is no rule to confirm this kind of issue.")


# ---------------------------------------------------------------- the chain
def _label(issue: dict) -> str:
    s = issue["status"]
    if s == "open":
        return f"Open – revealed after applying v{issue['revealed_in']}" if issue.get("revealed_in") else "Open"
    if s == "reopened":
        return f"Reopened in v{issue['status_since']}"
    if s == "closed":
        c = issue["closed_in"]
        return f"Closed in v{c['version']}" + (f" by candidate #{c['candidate_id']}" if c.get("candidate_id") else "")
    if s == "projected":
        return "Projected as resolved; pending fresh evidence"
    return "Not confirmed"


def _merge_subject(known: dict | None, new: dict) -> dict:
    """The issue's subject across versions: identity fields from the first sighting, FLOWS accumulated from every
    sighting (never replaced). Closure must then confirm every flow the issue ever recorded (review fix 1)."""
    if not known:
        return {k: (list(v) if isinstance(v, list) else v) for k, v in new.items()}
    merged = dict(known)
    for name, value in new.items():
        if name == "flows":
            merged["flows"] = list(known.get("flows") or []) + [x for x in value if x not in (known.get("flows") or [])]
        elif name not in merged or merged[name] in (None, "", []):
            merged[name] = value
    return merged


def _projected_services(view: VersionView) -> dict[str, dict]:
    """Issues for services the shown version only ASSUMES running, built from its own results (the kept recorded
    observation), keyed like a real stopped-service finding. Guarantees a projection is never silently dropped,
    even when no ancestor history mentions it (review fix 2)."""
    out = {}
    for code, result in view.results.items():
        if result.get("kind") not in ("service", "interface") or result.get("coverage") != "projected":
            continue
        node = norm_device(result.get("asset_node"))
        original = (result.get("detail") or {}).get("original_record") or {}
        if result["kind"] == "service":
            subject = {"device": node, "code": code, "observed_at": original.get("observed_at"), "interface": None}
            out[f"service|{node}|{code}"] = {"type": "service_stopped", "subject": subject, "device": result.get("asset_name"),
                                             "title": "Service assumed running (projected)",
                                             "summary": (f"{code}: a restart is assumed in this version; the recorded observation "
                                                         f"({original.get('state')} at {original.get('observed_at')}) is unchanged. "
                                                         "Pending fresh evidence.")}
        else:   # keyed like a real recorded-down finding (device + interface), so history joins the same issue
            iface = result.get("interface")
            subject = {"device": node, "code": code, "observed_at": original.get("observed_at"), "interface": iface}
            out[f"recorded_down|{node}|{norm_iface(iface) if iface else code}"] = {
                "type": "interface_recorded_down", "subject": subject, "device": result.get("asset_name"),
                "title": "Interface assumed restored (projected)",
                "summary": (f"{code}: {iface or 'the interface'} is assumed restored (admin up, oper up) in this version; the "
                            f"recorded observation (admin {original.get('admin_state')}, oper {original.get('oper_state')} at "
                            f"{original.get('observed_at')}) is unchanged. Pending fresh evidence.")}
    return out


def evaluate_chain(views: list[VersionView]) -> list[dict]:
    """views: the ancestry, oldest first, each with a completed analysis. The last one is the version shown."""
    issues: dict[str, dict] = {}
    for view in views:
        present: dict[str, dict] = {}
        for f in view.findings:
            key, subject = issue_key(f)
            if key in present:  # e.g. one policy denying several requirements' flows: one issue, all its flows
                merged = present[key]
                merged["finding_ids"].append(f["id"])
                for name in ("flows",):
                    if name in subject:
                        merged["subject"][name] = merged["subject"].get(name, []) + \
                            [x for x in subject[name] if x not in merged["subject"].get(name, [])]
                merged["codes"] = sorted(set(merged["codes"]) | set((f.get("evidence") or {}).get("requirement_codes") or []))
                continue
            present[key] = {"subject": subject, "finding": f, "finding_ids": [f["id"]],
                            "codes": sorted((f.get("evidence") or {}).get("requirement_codes") or [])}
        for key, item in present.items():
            f = item["finding"]
            known = issues.get(key)
            issue = known or {"key": key, "type": f["type"], "first_seen": view.number,
                              "revealed_in": None if view is views[0] else view.number}
            previous = issue.get("status")
            issue["sources"] = sorted(set(issue.get("sources") or []) | set((f.get("evidence") or {}).get("sources") or []))
            issue.update(subject=_merge_subject(known.get("subject") if known else None, item["subject"]),
                         title=f["title"], summary=f["summary"], device=f.get("device"),
                         requirement_codes=sorted(set((known or {}).get("requirement_codes") or []) | set(item["codes"])),
                         finding_ids=item["finding_ids"],
                         last_seen={"version": view.number, "run_id": view.run_id, "finding_ids": item["finding_ids"]}, evidence=[])
            if f["type"] == "policy_order_concern":
                issue["concern_state"] = "later_contradicts"   # reported by this run's own static check
            if previous == CLOSED:
                issue.update(status="reopened", status_since=view.number, closed_in=None)
            elif previous != "reopened":
                if previous != "open":
                    issue["status_since"] = view.number
                issue.update(status="open", closed_in=None)
            issues[key] = issue
        # Services this version only assumes running: always an issue (projected), with or without history.
        for key, item in _projected_services(view).items():
            if key in present or key in issues:
                continue
            issues[key] = {"key": key, "type": item["type"], "first_seen": view.number, "revealed_in": None,
                           "subject": item["subject"], "title": item["title"], "summary": item["summary"],
                           "device": item["device"], "requirement_codes": [item["subject"]["code"]], "finding_ids": [],
                           "last_seen": {"version": view.number, "run_id": view.run_id}, "evidence": [], "status": None}
        for key, issue in issues.items():
            if key in present:
                continue
            if issue["type"] == "policy_order_concern":
                state, issue["concern_state"], evidence = policy_order_state(issue["subject"], view)
            else:
                state, evidence = confirm(issue["type"], issue["subject"], view)
            if state == CLOSED:
                if issue.get("status") != CLOSED:
                    issue["closed_in"] = {"version": view.number, "candidate_id": view.candidate_id}
                    issue["status_since"] = view.number
            else:
                issue["closed_in"] = None
                if issue.get("status") != state:
                    issue["status_since"] = view.number
            issue.update(status=state, evidence=evidence, finding_ids=[])
        # The per-version timeline along THIS ancestry (branches and unapplied simulations never appear): the run,
        # finding ids and applied candidate of each step are kept so evidence links stay usable after closure.
        for key, issue in issues.items():
            issue.setdefault("history", []).append({
                "version": view.number, "run_id": view.run_id, "candidate_id": view.candidate_id, "status": issue["status"],
                "finding_ids": list(issue["finding_ids"]) if key in present else [], "evidence": list(issue.get("evidence") or []),
                **({"concern_state": issue["concern_state"]} if issue.get("concern_state") else {})})
    out = []
    for issue in issues.values():
        issue["label"] = _label(issue)
        sub = issue.pop("subject", None) or {}
        # the verified policy identity (from the finding's own evidence) is kept for row grouping
        if sub.get("policy_id") and sub.get("device"):
            issue["policy"] = {"device": sub["device"], "policy_id": str(sub["policy_id"])}
        out.append(issue)
    order = {"open": 0, "reopened": 0, "not_confirmed": 1, "projected": 2, "closed": 3}
    return sorted(out, key=lambda i: (order[i["status"]], i["type"], i["key"]))


POLICY_TYPES = ("excess_access", "broad_rule", "policy_deny", "policy_order_blocks_access")
STATUS_RANK = {"reopened": 0, "open": 1, "not_confirmed": 2, "projected": 3, "closed": 4}


def _group_status(statuses: list[str]) -> str:
    return min(statuses, key=lambda st: STATUS_RANK.get(st, 9))


def group_rows(issues: list[dict]) -> list[dict]:
    """Alert ROWS: issues about the SAME verified firewall policy (device + policy id from their own evidence, never
    titles) form one row carrying every component; everything else is a row of its own. A row's status is the most
    urgent component status; differing components are reported so the drawer can explain them."""
    by_policy: dict[str, list[dict]] = {}
    singles = []
    for i in issues:
        sub = i.get("policy") or {}
        pid, dev = sub.get("policy_id"), sub.get("device")
        if i["type"] in POLICY_TYPES and pid and dev:
            by_policy.setdefault(f"policy|{norm_device(dev)}|{pid}", []).append(i)
        else:
            singles.append(i)
    rows = []
    for key, members in by_policy.items():
        if len(members) == 1:
            singles.append(members[0]); continue
        statuses = [m["status"] for m in members]
        rows.append({"key": key, "kind": "policy", "device": members[0].get("device"), "policy_id": members[0]["policy"]["policy_id"],
                     "status": _group_status(statuses), "mixed": len(set(statuses)) > 1,
                     "components": [{"key": m["key"], "type": m["type"], "status": m["status"], "title": m["title"]} for m in members],
                     "requirement_codes": sorted({c for m in members for c in m.get("requirement_codes") or []}),
                     "title": f"Policy {members[0]['policy']['policy_id']} on {(members[0].get('device') or members[0]['policy']['device']).upper()}"})
    for i in singles:
        rows.append({"key": i["key"], "kind": "issue", "status": i["status"], "mixed": False, "components": [{"key": i["key"], "type": i["type"], "status": i["status"], "title": i["title"]}],
                     "requirement_codes": list(i.get("requirement_codes") or []), "title": i["title"], "device": i.get("device")})
    return rows


def counts(issues: list[dict], rows: list[dict] | None = None) -> dict[str, int]:
    """Counts per ROW (a grouped policy counts once), so the header badge and the table agree."""
    items = rows if rows is not None else issues
    return {"open": sum(1 for i in items if i["status"] in ("open", "reopened")),
            "not_confirmed": sum(1 for i in items if i["status"] == "not_confirmed"),
            "projected": sum(1 for i in items if i["status"] == "projected"),
            "closed": sum(1 for i in items if i["status"] == "closed")}


# ---------------------------------------------------------------- loading from the database
def latest_attempt(db: Session, snapshot: Snapshot, version: TwinVersion) -> AnalysisRun | None:
    """The version's latest ORIGINAL analysis attempt, whatever its status (never an older successful one)."""
    from app.services.twin import in_version
    return db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id, AnalysisRun.kind == "original",
                                               in_version(version)).order_by(AnalysisRun.id.desc()))


def latest_completed(db: Session, snapshot: Snapshot, version: TwinVersion) -> AnalysisRun | None:
    """The version's latest COMPLETED original analysis. A version's package is read-only, so a completed analysis
    stays valid evidence of what that version contained even if a later re-analysis of it failed (review fix 2)."""
    from app.services.twin import in_version
    return db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id, AnalysisRun.kind == "original",
                                               AnalysisRun.status == "done", in_version(version))
                     .order_by(AnalysisRun.id.desc()))


def _view(db: Session, settings: Settings, snapshot: Snapshot, version: TwinVersion, run: AnalysisRun,
          storage_path: str | None = None, number: int | None = None) -> VersionView:
    from app.services.analysis import Package
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.snapshot_id == snapshot.id))}
    reqs = {r.id: r for r in db.scalars(select(Requirement).where(Requirement.snapshot_id == snapshot.id))}
    by_code = {r.code: r for r in reqs.values()}
    findings = []
    for f in db.scalars(select(Finding).where(Finding.run_id == run.id).order_by(Finding.id)):
        codes = (f.evidence or {}).get("requirement_codes") or []
        target = by_code.get(codes[0]) if codes else None
        asset = assets.get(f.asset_id)
        findings.append({"id": f.id, "type": f.type, "title": f.title, "summary": f.summary,
                         "node": asset.batfish_name if asset else None, "device": asset.name if asset else None,
                         "evidence": f.evidence or {}, "grouping_key": f.grouping_key,
                         "target_interface": target.target_interface if target else None})
    results = {}
    for r in db.scalars(select(RequirementResult).where(RequirementResult.run_id == run.id)):
        req = reqs.get(r.requirement_id)
        if req is not None:
            target = assets.get(req.target_asset_id) if req.target_asset_id else None
            results[req.code] = {"status": r.status, "coverage": r.coverage, "detail": r.detail or {}, "kind": req.kind,
                                 "asset_node": target.batfish_name if target else None, "asset_name": target.name if target else None,
                                 "interface": req.target_interface}

    cache: dict[str, tuple[str | None, str | None]] = {}
    package_box: dict[str, Any] = {}

    def config_for(node: str) -> tuple[str | None, str | None]:
        node = norm_device(node)
        if node in cache:
            return cache[node]
        rel = text = None
        try:
            if "package" not in package_box:
                package_box["package"] = Package(settings, snapshot, storage_path or version.storage_path)
            package = package_box["package"]
            listed = package.json("assets_file", "assets.json").get("assets") or []
            entry = next((a for a in listed if norm_device(a.get("batfish_node")) == node), None)
            if entry and entry.get("config_file"):
                rel = str(entry["config_file"])
                try:
                    network = str(package.manifest.get("network_folder") or "network").rstrip("/") + "/"
                    rel_in_network = rel[len(network):] if rel.startswith(network) else rel
                    text = package.path(rel).read_text(encoding="utf-8", errors="replace")
                    rel = rel_in_network
                except Exception:  # noqa: BLE001 - unreadable file: the rule says "not confirmed"
                    text = None
        except Exception:  # noqa: BLE001 - unreadable package: the rule says "not confirmed"
            rel = text = None
        cache[node] = (rel, text)
        return cache[node]

    raw = (run.parse_report or {}).get("raw") or {}
    return VersionView(number=version.number if number is None else number, version_id=version.id,
                       candidate_id=version.candidate_id, run_id=run.id,
                       findings=findings, results=results,
                       interfaces=(run.config_facts or {}).get("interfaces") if run.config_facts else None,
                       file_status=list(raw.get("fileParseStatus") or []), config_for=config_for)


def ancestry(db: Session, version: TwinVersion) -> list[TwinVersion]:
    chain, seen, current = [], set(), version
    while current is not None and current.id not in seen:
        chain.append(current)
        seen.add(current.id)
        current = db.get(TwinVersion, current.parent_id) if current.parent_id else None
    return list(reversed(chain))


STATE_NOTES = {
    "updating": "This version is updating: its analysis has not finished, so there are no current issue statuses.",
    "verification_unavailable": "Verification unavailable: this version's latest analysis did not complete, so there "
                                "are no current issue statuses. Earlier results are not used instead.",
    "not_analysed": "This version has not been analysed yet, so there are no issue statuses.",
}


def issues_for_version(db: Session, settings: Settings, snapshot: Snapshot, version: TwinVersion) -> dict[str, Any]:
    run = latest_attempt(db, snapshot, version)
    out: dict[str, Any] = {"snapshot_id": snapshot.id,
                           "version": {"id": version.id, "number": version.number,
                                       "active": snapshot.active_version_id == version.id},
                           "run": {"id": run.id, "status": run.status} if run else None,
                           "state": "ready", "note": None, "issues": None, "counts": None, "history_gaps": []}
    if run is None:
        out.update(state="not_analysed", note=STATE_NOTES["not_analysed"])
        return out
    if run.status in ("queued", "running"):
        out.update(state="updating", note=STATE_NOTES["updating"])
        return out
    if run.status != "done":
        out.update(state="verification_unavailable", note=STATE_NOTES["verification_unavailable"])
        return out
    views = []
    out["history_notes"] = []
    for ancestor in ancestry(db, version)[:-1]:
        completed = latest_completed(db, snapshot, ancestor)      # history: what the ancestor's package contained
        if completed is None:
            out["history_gaps"].append(ancestor.number)
            continue
        attempt = latest_attempt(db, snapshot, ancestor)
        if attempt is not None and attempt.id != completed.id:
            out["history_notes"].append(f"v{ancestor.number}: history taken from its completed analysis (run #{completed.id}); "
                                        f"its later analysis (run #{attempt.id}) is {attempt.status}.")
        views.append(_view(db, settings, snapshot, ancestor, completed))
    views.append(_view(db, settings, snapshot, version, run))
    issues = evaluate_chain(views)
    rows = group_rows(issues)
    out.update(issues=issues, rows=rows, counts=counts(issues, rows))
    if out["history_gaps"]:
        out["note"] = ("Earlier versions without any completed analysis (" +
                       ", ".join(f"v{n}" for n in out["history_gaps"]) + ") are not part of this history.")
    return out


def issues_for_candidate(db: Session, settings: Settings, snapshot: Snapshot, candidate) -> dict[str, Any]:
    """Issue statuses a SIMULATION would produce: the base version's history plus the candidate run, evaluated on
    the fly. Nothing is stored and the active twin's statuses/history are untouched: this only explains what the
    candidate repaired, revealed, left open, could not confirm, or merely projects."""
    from app.services.simulation import latest_candidate_run
    from app.services.twin import version_of_run
    base = db.get(AnalysisRun, candidate.base_run_id)
    base_version = version_of_run(db, base)
    run = latest_candidate_run(db, candidate)
    out: dict[str, Any] = {"candidate_id": candidate.id, "simulated": True, "applied": False,
                           "base_version": {"id": base_version.id, "number": base_version.number} if base_version else None,
                           "run": {"id": run.id, "status": run.status} if run else None,
                           "state": "ready", "note": None, "issues": None, "counts": None, "history_gaps": [], "history_notes": []}
    if run is None:
        out.update(state="not_analysed", note="This candidate has not been simulated yet.")
        return out
    if run.status in ("queued", "running"):
        out.update(state="updating", note="The simulation is still running.")
        return out
    if run.status != "done":
        out.update(state="verification_unavailable", note="The simulation did not complete, so there are no issue statuses.")
        return out
    views = []
    for ancestor in ancestry(db, base_version) if base_version else []:
        completed = latest_completed(db, snapshot, ancestor)
        if completed is None:
            out["history_gaps"].append(ancestor.number)
            continue
        views.append(_view(db, settings, snapshot, ancestor, completed))
    sim_number = (base_version.number if base_version else 0) + 1
    views.append(_view(db, settings, snapshot, base_version, run, storage_path=candidate.storage_path, number=sim_number))
    issues = evaluate_chain(views)
    base_static = bool((base.config_facts or {}).get("static_checks")) if base else False
    for issue in issues:
        issue["simulated"] = True
        if (issue.get("revealed_in") == sim_number and not base_static
                and (issue["type"] == "policy_order_concern" or (issue["type"] == "missing_vlan" and
                     "static VLAN-path check" in (issue.get("sources") or [])))):
            issue["revealed_in"] = None
            issue["revealed_by_simulation"] = False
            issue["note"] = "Found by a static check that was not run on the base analysis; re-run the base analysis to tell whether it is new."
            out["history_notes"].append(f"Static checks were not part of run #{base.id}; concerns they find are not labelled as revealed.")
        if issue.get("closed_in") and issue["closed_in"].get("version") == sim_number:
            issue["closed_in"] = {"version": None, "candidate_id": candidate.id, "simulated": True}
        if issue.get("revealed_in") == sim_number:
            issue["revealed_in"] = None
            issue["revealed_by_simulation"] = True
    rows = group_rows(issues)
    out.update(issues=issues, rows=rows, counts=counts(issues, rows),
               note=f"Simulation of candidate #{candidate.id} on v{base_version.number if base_version else 0}: not applied. "
                    "These statuses are not the twin's.")
    return out
