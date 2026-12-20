"""Traffic that ends at a network device itself (its own interface address), and what the forwarding model can and
cannot say about it.

The engine models DELIVERY to the device: a packet to one of its addresses is "accepted" at that node. It does not
model whether a management service (SSH, Telnet, HTTP, HTTPS, SNMP) listens there, which interfaces allow it, or how
`allowaccess` is set — those lines are not part of the model (see services/preparation.py). So:

- a device-terminated flow is identified by explicit evidence only: the destination address is configured on an
  interface of a network device in THIS run's interface table (never by role names or guesses), and the service by the
  requirement's own protocol/port against the catalogue below;
- ICMP (ping) and every non-catalogue protocol/port to a device are left exactly as the engine reports them (routing
  protocols included); a non-catalogue device-terminated flow only gains a note that the device's handling is not
  modelled;
- a catalogue management-service flow whose traffic the engine DELIVERS is never presented as a verified pass or a
  verified failure of service access. Its requirement states which question it asks with `intent`:
    "reach"   — may/must the traffic reach the device at all? Delivery decides (today's logic), with a note.
    "service" — may/must the management service be accessible? Delivery alone cannot settle it → Unknown,
                coverage "not_modelled"; blocked traffic still decides (an allow fails, a deny passes).
    absent    — ambiguous: handled as "service", and the note asks for the intent to be stated.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

INTERFACE_NAME = re.compile(r"^(?P<node>[^\[]+)\[(?P<iface>[^\]]+)\]$")
MANAGEMENT_SERVICES: dict[tuple[str, int], str] = {("TCP", 22): "SSH", ("TCP", 23): "Telnet", ("TCP", 80): "HTTP",
                                                   ("TCP", 443): "HTTPS", ("UDP", 161): "SNMP"}
INTENTS = ("reach", "service")
DELIVERED = {"ACCEPTED"}


def device_addresses(interface_rows: list[dict], assets: list[dict]) -> dict[str, str]:
    """ip -> node for every address configured on an interface of a NETWORK DEVICE (an asset without a host `ip`),
    read from the run's own interface table."""
    device_nodes = {str(a["batfish_node"]).lower() for a in assets if not a.get("ip")}
    out: dict[str, str] = {}
    for row in interface_rows:
        match = INTERFACE_NAME.match(str(row.get("Interface", "")))
        if not match or match["node"].lower() not in device_nodes:
            continue
        candidates = [row.get("Primary_Address")] + list(row.get("All_Prefixes") or [])
        for value in candidates:
            if not value:
                continue
            try:
                out[str(ipaddress.ip_interface(str(value)).ip)] = match["node"].lower()
            except ValueError:
                continue
    return out


def classify(dst_ip: str, protocol: str, port: int | None, addresses: dict[str, str]) -> dict[str, Any] | None:
    """None for ordinary transit traffic and for ICMP to a device; otherwise the device and, for a catalogue service,
    its name."""
    node = addresses.get(str(dst_ip))
    if node is None or str(protocol).upper() == "ICMP":
        return None
    service = MANAGEMENT_SERVICES.get((str(protocol).upper(), port)) if port is not None else None
    return {"device": node, "kind": "management_service" if service else "device_terminated", "service": service}


def limitation_text(kind: str, device: str, service: str | None, intent: str | None) -> str:
    if kind == "device_terminated":
        return (f"The destination is {device.upper()} itself. The analysis models delivery to the device, not what the device "
                "does with the traffic.")
    base = (f"The destination is {device.upper()} itself and the service is {service}. The analysis models delivery to the "
            f"device; whether its {service} management service accepts the connection is not modelled.")
    if intent == "reach":
        return base + " This requirement asks about reaching the device, so delivery decides."
    if intent == "service":
        return base + " This requirement asks about the management service, which delivery alone cannot settle."
    return base + " State the requirement's intent ('reach' or 'service') to decide; until then the result is Unknown."


def apply_limitation(result: dict[str, Any], requirement: dict, addresses: dict[str, str]) -> dict[str, Any]:
    """Adjust a requirement result for device-terminated flows. Ordinary flows are untouched."""
    if not addresses or not result.get("flows"):
        return result
    intent = requirement.get("intent") if requirement.get("intent") in INTENTS else None
    kinds: list[dict] = []
    undetermined = 0
    for flow in result["flows"]:
        c = classify(flow["dst"], flow["protocol"], flow.get("port"), addresses)
        if c is None:
            continue
        flow["device_terminated"] = c
        kinds.append(c)
        if c["kind"] == "management_service" and intent != "reach" and set(flow["dispositions"]) & DELIVERED:
            undetermined += 1
            flow["undetermined"] = True
    if not kinds:
        return result
    notes = list(result.get("notes") or [])
    seen = set()
    for c in kinds:
        key = (c["kind"], c["device"], c["service"])
        if key in seen:
            continue
        seen.add(key)
        notes.append(limitation_text(c["kind"], c["device"], c["service"], intent))
    result["notes"] = list(dict.fromkeys(notes))
    result["limitation"] = {"kinds": sorted({c["kind"] for c in kinds}), "devices": sorted({c["device"] for c in kinds}),
                            "services": sorted({c["service"] for c in kinds if c["service"]}), "intent": intent,
                            "undetermined_flows": undetermined}
    if undetermined:
        # delivery is not service access: never a pass (allow) and never a confirmed excess (deny) on delivery alone
        result["status"] = "unknown"
        result["coverage"] = "not_modelled"
        result["failed_flows"] = sum(1 for f in result["flows"] if not f.get("undetermined") and _failed(f, requirement))
    return result


def _failed(flow: dict, requirement: dict) -> bool:
    ds = set(flow.get("dispositions") or [])
    allow = requirement.get("expected") == "allow"
    success = {"ACCEPTED", "DELIVERED_TO_SUBNET", "EXITS_NETWORK"}
    return bool(ds) and ((allow and ds != {"ACCEPTED"}) or (not allow and bool(ds & success)))


def path_limitation(dst_ip: str, protocol: str, port: int | None, addresses: dict[str, str]) -> dict[str, Any] | None:
    """For a path test: the limitation to attach when the destination is a device itself."""
    c = classify(dst_ip, protocol, port, addresses)
    if c is None:
        return None
    return {**c, "text": limitation_text(c["kind"], c["device"], c["service"], None).replace(
        " State the requirement's intent ('reach' or 'service') to decide; until then the result is Unknown.",
        " A path test shows delivery only.")}


MANAGEMENT_CLAIM = re.compile(
    r"\b(?:management|admin(?:istrative)?)\s+(?:access|service|session|login)\b[^.]{0,80}?\b(?:is|was|are|were)\s+"
    r"(?:verified|confirmed|allowed|permitted|reachable|accessible|working|possible)\b", re.I)


def management_claim_problems(text: str, facts_text: str) -> list[str]:
    """When the facts carry a device-terminated limitation, an answer must not claim management access was verified."""
    if "management service accepts the connection is not modelled" not in facts_text:
        return []
    return [f"It claims management access was verified ('{m.group(0)}'), but the analysis only models delivery to the "
            "device; whether the management service accepts the connection is not modelled."
            for m in MANAGEMENT_CLAIM.finditer(text)]
