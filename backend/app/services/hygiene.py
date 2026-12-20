"""Hygiene check: firewall rules that accept everything.

Reads the configs directly (Python), so a broad rule is reported even when no requirement
happens to test the traffic it allows. Supports FortiOS policies and Cisco IOS ACL lines.
An object name that is not defined is skipped: the parse gate already blocks such configs.
"""
import ipaddress
import re
import shlex

SECTION = r"^config {name}\s*\n(?P<body>.*?)^end\s*$"
EDIT = re.compile(r"^\s*edit\s+(?P<name>.+?)\s*\n(?P<body>.*?)^\s*next\s*$", re.M | re.S)
CISCO_ANY = re.compile(r"^\s*(?:\d+\s+)?permit\s+ip\s+any\s+any\b.*$", re.M | re.I)


def _blocks(text: str, section: str) -> dict[str, dict[str, list[str]]]:
    match = re.search(SECTION.format(name=re.escape(section)), text, re.M | re.S)
    if not match:
        return {}
    blocks = {}
    for edit in EDIT.finditer(match["body"]):
        attrs: dict[str, list[str]] = {}
        for line in edit["body"].splitlines():
            parts = shlex.split(line.strip(), posix=True) if line.strip().startswith("set ") else []
            if len(parts) >= 2:
                attrs[parts[1]] = parts[2:]
        blocks[edit["name"].strip().strip('"')] = attrs
    return blocks


def _any_address(attrs: dict[str, list[str]] | None) -> bool:
    if attrs is None:
        return False
    if any(k in attrs for k in ("fqdn", "start-ip", "wildcard", "country", "macaddr")):
        return False
    subnet = attrs.get("subnet", ["0.0.0.0", "0.0.0.0"])  # FortiOS default when not set
    try:
        return ipaddress.ip_network("/".join(subnet[:2]), strict=False).prefixlen == 0
    except ValueError:
        return False


def _any_service(attrs: dict[str, list[str]] | None) -> bool:
    if attrs is None:
        return False
    if [p.upper() for p in attrs.get("protocol", [])] == ["IP"] and attrs.get("protocol-number", ["0"]) == ["0"]:
        return True
    return attrs.get("tcp-portrange") == ["1-65535"] and attrs.get("udp-portrange") == ["1-65535"]


def broad_fortios_policies(text: str) -> list[dict]:
    addresses = _blocks(text, "firewall address")
    services = _blocks(text, "firewall service custom")
    found = []
    for policy_id, p in _blocks(text, "firewall policy").items():
        if [a.lower() for a in p.get("action", [])] != ["accept"] or p.get("status") == ["disable"]:
            continue
        if (any(_any_address(addresses.get(a)) for a in p.get("srcaddr", []))
                and any(_any_address(addresses.get(a)) for a in p.get("dstaddr", []))
                and any(_any_service(services.get(s)) for s in p.get("service", []))):
            found.append({"policy_id": policy_id, "name": (p.get("name") or [None])[0],
                          "srcintf": p.get("srcintf", []), "dstintf": p.get("dstintf", [])})
    return found


def broad_cisco_lines(text: str) -> list[str]:
    return [m.group(0).strip() for m in CISCO_ANY.finditer(text)]


def hygiene_findings(configs: dict[str, str]) -> list[dict]:
    """configs: Batfish node name -> config text."""
    findings = []
    for node, text in configs.items():
        for p in broad_fortios_policies(text):
            label = f"policy {p['policy_id']}" + (f" ({p['name']})" if p["name"] else "")
            scope = f" from {', '.join(p['srcintf']) or 'any'} to {', '.join(p['dstintf']) or 'any'}"
            findings.append({"type": "broad_rule", "node": node, "grouping_key": f"{node}:policy:{p['policy_id']}",
                             "title": "Firewall rule accepts everything",
                             "summary": (f"{label.capitalize()} on {node.upper()} accepts any source, any destination "
                                         f"and any service{scope}."),
                             "evidence": {"requirement_codes": [], "policy": p}})
        for line in broad_cisco_lines(text):
            findings.append({"type": "broad_rule", "node": node, "grouping_key": None,
                             "title": "Access list permits everything",
                             "summary": f"{node.upper()} has an access-list line permitting any IP traffic: '{line}'.",
                             "evidence": {"requirement_codes": [], "line": line}})
    return findings
