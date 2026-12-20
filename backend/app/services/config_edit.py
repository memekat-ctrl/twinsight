"""Deterministic config edits for Simulation Lab.

Each function takes the REAL config text and returns (new_text, problems). If anything does
not match the real config (unknown policy, interface, object, an edit that changes nothing),
the edit is refused with a reason: nothing is guessed or filled in. Line endings and
indentation of the original file are preserved.
"""
import ipaddress
import re

from app.services.network_facts import parse_vlans


def _lines(text: str) -> tuple[list[str], str]:
    newline = "\r\n" if "\r\n" in text else "\n"
    return text.split(newline), newline


def is_fortios(text: str) -> bool:
    return bool(re.search(r"^config (system|firewall|router) ", text, re.M))


# ---------------- FortiOS ----------------
def _section(lines: list[str], name: str) -> tuple[int, int] | None:
    for i, line in enumerate(lines):
        if line.strip() == f"config {name}" and not line.startswith(" "):
            for j in range(i + 1, len(lines)):
                if lines[j].strip() == "end" and not lines[j].startswith(" "):
                    return i, j
    return None


def _edits(lines: list[str], section: tuple[int, int]) -> dict[str, tuple[int, int]]:
    found, start, name = {}, None, None
    for k in range(section[0] + 1, section[1]):
        stripped = lines[k].strip()
        if stripped.startswith("edit "):
            start, name = k, stripped[5:].strip().strip('"')
        elif stripped == "next" and start is not None:
            found[name] = (start, k)
            start = None
    return found


def fortios_names(text: str, section: str) -> set[str]:
    lines, _ = _lines(text)
    sec = _section(lines, section)
    return set(_edits(lines, sec)) if sec else set()


# FortiOS keeps a policy's settings in a fixed order; an inserted line goes where the device itself would print it.
POLICY_FIELD_ORDER = ("name", "uuid", "srcintf", "dstintf", "srcaddr", "dstaddr", "action", "schedule", "service")


def fortios_policy_order(text: str) -> list[str]:
    """Policy ids in configuration order (= evaluation order on the device)."""
    lines, _ = _lines(text)
    sec = _section(lines, "firewall policy")
    if not sec:
        return []
    return [pid for pid, _span in sorted(_edits(lines, sec).items(), key=lambda item: item[1][0])]


def _insert_policy_line(lines: list[str], start: int, end: int, field: str, value: str) -> list[str]:
    """The block with `set field value` inserted at FortiOS's own position for that field (after the last earlier field
    present, else before the first later field, else right after the edit line), with the block's own indentation."""
    order = POLICY_FIELD_ORDER.index(field)
    indent = next((lines[k][:len(lines[k]) - len(lines[k].lstrip())] for k in range(start + 1, end) if lines[k].strip().startswith("set ")),
                  lines[start][:len(lines[start]) - len(lines[start].lstrip())] + "    ")
    positions = {}
    for k in range(start + 1, end):
        m = re.match(r"^\s*set (\S+)\b", lines[k])
        if m and m.group(1) in POLICY_FIELD_ORDER:
            positions.setdefault(m.group(1), k)
    earlier = [positions[f] for f in POLICY_FIELD_ORDER[:order] if f in positions]
    later = [positions[f] for f in POLICY_FIELD_ORDER[order + 1:] if f in positions]
    at = max(earlier) + 1 if earlier else min(later) if later else start + 1
    return lines[:at] + [f"{indent}set {field} {value}"] + lines[at:]


def _move_policy(lines: list[str], nl: str, policies: dict[str, tuple[int, int]], policy_id: str,
                 before: str | None, after: str | None) -> tuple[str | None, list[str]]:
    """Move the WHOLE `edit … next` block of `policy_id` to just before (or just after) another policy's block. The
    block text, and so the policy's id and every setting, is unchanged; only its position in the section moves."""
    if (before is None) == (after is None):
        return None, ["move_policy needs exactly one target: 'before' or 'after', the id of an existing policy."]
    target = str(before if before is not None else after)
    if target not in policies:
        return None, [f"Policy {target} (the move target) does not exist in this firewall's configuration."]
    if target == policy_id:
        return None, [f"Policy {policy_id} cannot be moved relative to itself."]
    start, end = policies[policy_id]
    t_start, t_end = policies[target]
    order = sorted(policies, key=lambda pid: policies[pid][0])
    i, j = order.index(policy_id), order.index(target)
    if (before is not None and i == j - 1) or (after is not None and i == j + 1):
        where = "before" if before is not None else "after"
        return None, [f"Policy {policy_id} is already directly {where} policy {target}: the change would do nothing."]
    block = lines[start:end + 1]
    rest = lines[:start] + lines[end + 1:]
    shift = len(block) if start < t_start else 0
    at = (t_start if before is not None else t_end + 1) - shift
    new_lines = rest[:at] + block + rest[at:]
    new_text = nl.join(new_lines)
    # the move must keep every policy, with the same id and the same block text
    after_sec = _section(new_lines, "firewall policy")
    after_edits = _edits(new_lines, after_sec) if after_sec else {}
    same = set(after_edits) == set(policies) and all(
        new_lines[s:e + 1] == lines[policies[pid][0]:policies[pid][1] + 1] for pid, (s, e) in after_edits.items())
    if not same:
        return None, ["The move could not be made without altering a policy block; nothing was changed."]
    return new_text, []


def fortios_policy_change(text: str, operation: str, policy_id: str, action: str | None = None,
                          srcaddr: list[str] | None = None, before: str | None = None,
                          after: str | None = None) -> tuple[str | None, list[str]]:
    lines, nl = _lines(text)
    sec = _section(lines, "firewall policy")
    policies = _edits(lines, sec) if sec else {}
    if str(policy_id) not in policies:
        return None, [f"Policy {policy_id} does not exist in this firewall's configuration."]
    start, end = policies[str(policy_id)]
    if operation == "delete_policy":
        return nl.join(lines[:start] + lines[end + 1:]), []
    if operation == "move_policy":
        return _move_policy(lines, nl, policies, str(policy_id), before, after)
    if operation == "set_action":
        if action not in ("accept", "deny"):
            return None, ["The action must be 'accept' or 'deny'."]
        field, value = "action", action
    elif operation == "set_source":
        if not srcaddr:
            return None, ["set_source needs at least one address object."]
        missing = [a for a in srcaddr if a not in fortios_names(text, "firewall address")]
        if missing:
            return None, [f"Address object(s) not defined in this firewall: {', '.join(missing)}."]
        field, value = "srcaddr", " ".join(f'"{a}"' for a in srcaddr)
    else:
        return None, [f"Unknown firewall policy operation: {operation}."]
    for k in range(start, end):
        if re.match(rf"^\s*set {field}\b", lines[k]):
            indent = lines[k][:len(lines[k]) - len(lines[k].lstrip())]
            new = f"{indent}set {field} {value}"
            if lines[k] == new:
                return None, [f"Policy {policy_id} already has {field} {value}: the change would do nothing."]
            return nl.join(lines[:k] + [new] + lines[k + 1:]), []
    if field == "action":
        # No action line: FortiOS applies its default, deny. Setting deny would change nothing; setting accept needs
        # the explicit line, inserted where the device prints it (after dstaddr, before schedule).
        if value == "deny":
            return None, [f"Policy {policy_id} has no 'action' line, which FortiOS treats as deny: setting deny would do nothing."]
        return nl.join(_insert_policy_line(lines, start, end, "action", value)), []
    return None, [f"Policy {policy_id} has no '{field}' line to change."]


def fortios_add_static_route(text: str, network: str, gateway: str, interface: str | None) -> tuple[str | None, list[str]]:
    lines, nl = _lines(text)
    net = ipaddress.ip_network(network, strict=False)
    if not interface:
        return None, ["A FortiGate static route needs the outgoing interface."]
    if interface not in fortios_names(text, "system interface"):
        return None, [f"Interface {interface} does not exist on this firewall."]
    sec = _section(lines, "router static")
    if sec is None:
        return None, ["This firewall has no 'config router static' section to add the route to."]
    routes = _edits(lines, sec)
    for name, (s, e) in routes.items():
        block = " ".join(lines[s:e])
        if f"set dst {net.network_address} {net.netmask}" in block:
            return None, [f"A route to {net} already exists (edit {name})."]
    new_id = max([int(n) for n in routes if n.isdigit()] or [0]) + 1
    block = [f"    edit {new_id}", f"        set dst {net.network_address} {net.netmask}",
             f"        set gateway {gateway}", f'        set device "{interface}"', "    next"]
    return nl.join(lines[:sec[1]] + block + lines[sec[1]:]), []


# ---------------- Cisco IOS ----------------
def _interface_block(lines: list[str], name: str) -> tuple[int, int] | None:
    for i, line in enumerate(lines):
        if line.strip() == f"interface {name}":
            for j in range(i + 1, len(lines)):
                if lines[j].startswith("!") or lines[j].startswith("interface ") or lines[j].strip() == "end":
                    return i, j
            return i, len(lines)
    return None


def cisco_no_shutdown(text: str, interface: str) -> tuple[str | None, list[str]]:
    lines, nl = _lines(text)
    block = _interface_block(lines, interface)
    if block is None:
        return None, [f"Interface {interface} does not exist on this device."]
    for k in range(block[0] + 1, block[1]):
        if lines[k].strip() == "shutdown":
            indent = lines[k][:len(lines[k]) - len(lines[k].lstrip())]
            return nl.join(lines[:k] + [f"{indent}no shutdown"] + lines[k + 1:]), []
    return None, [f"Interface {interface} is not shut down: the change would do nothing."]


def cisco_trunk_add_vlan(text: str, interface: str, vlan: int) -> tuple[str | None, list[str]]:
    lines, nl = _lines(text)
    block = _interface_block(lines, interface)
    if block is None:
        return None, [f"Interface {interface} does not exist on this device."]
    body = [lines[k].strip() for k in range(block[0] + 1, block[1])]
    if "switchport mode trunk" not in body:
        return None, [f"Interface {interface} is not a trunk."]
    allowed = [b for b in body if b.startswith("switchport trunk allowed vlan")]
    plain = re.compile(r"^switchport trunk allowed vlan \d{1,4}(?:-\d{1,4})?(?:,\d{1,4}(?:-\d{1,4})?)*$")
    if len(allowed) > 1 or (allowed and not plain.match(allowed[0])):
        return None, [f"{interface}'s allowed-VLAN configuration ({'; '.join(allowed)}) uses syntax TwinSight does not edit "
                      "automatically (all, none, add, remove, except or several lines). Edit it manually."]
    for k in range(block[0] + 1, block[1]):
        match = re.match(r"^(\s*)switchport trunk allowed vlan (\S+)\s*$", lines[k])
        if match:
            vlans = parse_vlans(match.group(2))
            if vlan in vlans:
                return None, [f"VLAN {vlan} is already allowed on {interface}: the change would do nothing."]
            new_list = ",".join(str(v) for v in sorted(vlans | {vlan}))
            return nl.join(lines[:k] + [f"{match.group(1)}switchport trunk allowed vlan {new_list}"] + lines[k + 1:]), []
    return None, [f"{interface} has no 'switchport trunk allowed vlan' line: it already carries every VLAN."]


def cisco_add_static_route(text: str, network: str, gateway: str) -> tuple[str | None, list[str]]:
    lines, nl = _lines(text)
    net = ipaddress.ip_network(network, strict=False)
    new = f"ip route {net.network_address} {net.netmask} {gateway}"
    if any(line.strip().startswith(f"ip route {net.network_address} {net.netmask} ") for line in lines):
        return None, [f"A route to {net} already exists on this device."]
    last_route = max((i for i, line in enumerate(lines) if line.startswith("ip route ")), default=None)
    if last_route is not None:
        at = last_route + 1
    else:
        at = next((i for i, line in enumerate(lines) if line.strip() == "end"), len(lines))
    return nl.join(lines[:at] + [new] + lines[at:]), []
