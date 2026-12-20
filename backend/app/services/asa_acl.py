"""Cisco ASA access-lists: read them from an uploaded configuration, map the engine's filter evidence onto an exact
entry, and write the two edits this release supports (remove an exact entry; insert a narrow entry at a chosen
position). Syntax follows the ASA 9.1 configuration guide, "Adding an Extended Access Control List":

    access-list NAME extended {permit | deny} PROTOCOL SOURCE DESTINATION [eq PORT]
    access-group NAME {in | out} interface NAMEIF

ASA evaluates the entries of a named access-list in the order they appear, first match wins, implicit deny at the end.
In a saved configuration that order is the file order, so an insertion is a line placed before or after an existing
entry of the same access-list (the CLI's `line N` keyword is the interactive form of the same thing).

Nothing here guesses: an entry is only "verified" as the deciding one when the engine's `Line_Content` for that
filter matches exactly one entry of that access-list in the uploaded file. Anything else is reported as unverified
and the analyst chooses the entry.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

ASA_HEADER = re.compile(r"^ASA Version\s", re.M)
ENTRY = re.compile(r"^access-list\s+(?P<acl>\S+)\s+(?:line\s+\d+\s+)?(?P<kind>extended|standard|remark|ethertype|webtype)\b\s*(?P<body>.*)$")
BINDING = re.compile(r"^access-group\s+(?P<acl>\S+)\s+(?P<direction>in|out)\s+interface\s+(?P<nameif>\S+)\s*$")
OBJECT = re.compile(r"^object\s+(?:network|service)\s+(?P<name>\S+)\s*$")
OBJECT_GROUP = re.compile(r"^object-group\s+(?:network|service|protocol|icmp-type)\s+(?P<name>\S+)(?:\s+\S+)?\s*$")
NAME = re.compile(r"^[A-Za-z0-9_.:+-]{1,64}$")
PROTOCOLS = ("ip", "tcp", "udp", "icmp")
PORT_NAMES = {"www": 80, "http": 80, "https": 443, "smtp": 25, "ssh": 22, "domain": 53, "ftp": 21, "telnet": 23,
              "ntp": 123, "snmp": 161, "pop3": 110, "imap4": 143, "ldap": 389, "radius": 1645, "radius-acct": 1646,
              "tftp": 69, "syslog": 514, "rdp": 3389}
IMPLICIT = {None, "", "default", "no-match", "(default)", "implicit deny", "implicit-deny"}


def is_asa(text: str) -> bool:
    return bool(ASA_HEADER.search(text or ""))


def _lines(text: str) -> tuple[list[str], str]:
    nl = "\r\n" if "\r\n" in text else "\n"
    return text.replace("\r\n", "\n").split("\n"), nl


def normalise(line: Any) -> str:
    """Whitespace-insensitive, case-insensitive form of an access-list line or its body, without a `line N` marker."""
    s = re.sub(r"\s+", " ", str(line or "")).strip().lower()
    return re.sub(r"^(access-list \S+) line \d+ ", r"\1 ", s)


def _body_fields(body: str) -> dict[str, Any] | None:
    """Best-effort split of an extended entry body into action / protocol / source / destination / service.
    Returns None when the body is not in a form this reader understands; the raw text is still kept by the caller."""
    toks = body.split()
    if len(toks) < 4 or toks[0] not in ("permit", "deny"):
        return None
    action, i = toks[0], 1

    def protocol() -> str | None:
        nonlocal i
        if toks[i] in ("object", "object-group"):
            if i + 1 >= len(toks):
                return None
            value = f"{toks[i]} {toks[i + 1]}"; i += 2; return value
        value = toks[i]; i += 1; return value

    def address() -> str | None:
        nonlocal i
        if i >= len(toks):
            return None
        t = toks[i]
        if t in ("any", "any4", "any6"):
            i += 1; return t
        if t in ("host", "object", "object-group", "interface"):
            if i + 1 >= len(toks):
                return None
            value = f"{t} {toks[i + 1]}"; i += 2; return value
        if i + 1 < len(toks) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", t) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", toks[i + 1]):
            value = f"{t} {toks[i + 1]}"; i += 2; return value
        if "/" in t or ":" in t:
            i += 1; return t
        return None

    def ports() -> str:
        nonlocal i
        if i < len(toks) and toks[i] in ("eq", "lt", "gt", "neq") and i + 1 < len(toks):
            value = f"{toks[i]} {toks[i + 1]}"; i += 2; return value
        if i < len(toks) and toks[i] == "range" and i + 2 < len(toks):
            value = " ".join(toks[i:i + 3]); i += 3; return value
        if i < len(toks) and toks[i] == "object-group" and i + 1 < len(toks):
            value = f"{toks[i]} {toks[i + 1]}"; i += 2; return value
        return ""

    proto = protocol()
    if proto is None:
        return None
    src = address()
    if src is None:
        return None
    src_port = ports()
    dst = address()
    if dst is None:
        return None
    dst_port = ports()
    rest = toks[i:]
    return {"action": action, "protocol": proto, "source": src, "source_port": src_port or None,
            "destination": dst, "destination_port": dst_port or None,
            "flags": [t for t in rest if t in ("log", "inactive", "disable", "default")], "trailing": " ".join(rest) or None}


def parse(text: str) -> dict[str, Any]:
    """Every named access-list with its ordered entries (file order), the access-group bindings, nameif → interface,
    and the object / object-group names an inserted entry may refer to."""
    lines, _ = _lines(text)
    acls: dict[str, dict[str, Any]] = {}
    bindings: list[dict[str, str]] = []
    nameifs: dict[str, str] = {}
    objects: list[str] = []
    groups: list[str] = []
    current_if = None
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip()
        if line.startswith("interface "):
            current_if = line.split(None, 1)[1].strip()
            continue
        if line.startswith(" nameif ") and current_if:
            nameifs[line.split()[1]] = current_if
            continue
        if line and not line[0].isspace():
            current_if = None
        m = ENTRY.match(line)
        if m:
            acl = acls.setdefault(m.group("acl"), {"name": m.group("acl"), "entries": [], "remarks": [], "first_line": number, "last_line": number})
            acl["last_line"] = number
            if m.group("kind") == "remark":
                acl["remarks"].append({"line_no": number, "text": line.strip()})
                continue
            fields = _body_fields(m.group("body")) if m.group("kind") == "extended" else None
            acl["entries"].append({"index": len(acl["entries"]) + 1, "line_no": number, "text": line.strip(),
                                   "kind": m.group("kind"), "body": m.group("body").strip(),
                                   "action": (fields or {}).get("action") or (m.group("body").split() or [None])[0],
                                   "fields": fields})
            continue
        b = BINDING.match(line)
        if b:
            bindings.append({"acl": b.group("acl"), "direction": b.group("direction"), "nameif": b.group("nameif")})
            continue
        o = OBJECT.match(line)
        if o:
            objects.append(o.group("name")); continue
        g = OBJECT_GROUP.match(line)
        if g:
            groups.append(g.group("name"))
    for b in bindings:
        b["interface"] = nameifs.get(b["nameif"])
    for acl in acls.values():
        acl["bindings"] = [b for b in bindings if b["acl"] == acl["name"]]
    return {"platform": "asa" if is_asa(text) else "other", "acls": acls, "bindings": bindings, "nameifs": nameifs,
            "objects": sorted(set(objects)), "object_groups": sorted(set(groups))}


# FLOW: Maps the engine's deciding line onto the uploaded configuration text. Only a single exact match counts
# as verified; a duplicate or a missing line is reported as such, so a finding never points at a line by guesswork.
def match_entry(parsed: dict[str, Any], filter_name: Any, line_content: Any) -> dict[str, Any]:
    """Map the engine's (Filter_Name, Line_Content) onto one entry of the uploaded configuration.

    status: verified   exactly one entry of that access-list has the same text (whole line or body, whitespace- and
                       case-insensitive); `entry` is it
            implicit   the engine reported no matching entry (the access-list's implicit deny)
            no_acl     the filter name is not an access-list of this configuration
            no_match   the content matches no entry of that access-list
            ambiguous  the content matches more than one entry (duplicate text in the file)"""
    name = str(filter_name or "").strip()
    content = normalise(line_content)
    if content in IMPLICIT or str(line_content).strip().lower() in IMPLICIT:
        return {"status": "implicit", "entry": None, "acl": name or None, "line_content": line_content}
    acl = parsed["acls"].get(name)
    if acl is None:
        # the engine may quote the filter with its direction or interface; try a unique suffix/prefix match on names
        candidates = [a for a in parsed["acls"] if name and (name == a or name.endswith(a) or a.endswith(name))]
        if len(candidates) != 1:
            return {"status": "no_acl", "entry": None, "acl": name or None, "line_content": line_content}
        name, acl = candidates[0], parsed["acls"][candidates[0]]
    hits = []
    for e in acl["entries"]:
        forms = {normalise(e["text"]), normalise(e["body"]), normalise(f"{e['kind']} {e['body']}")}
        if content in forms or any(content.endswith(" " + f) or f.endswith(" " + content) for f in forms if f):
            hits.append(e)
    if len(hits) == 1:
        return {"status": "verified", "entry": hits[0], "acl": name, "line_content": line_content}
    return {"status": "ambiguous" if hits else "no_match", "entry": None, "acl": name, "line_content": line_content,
            "candidates": [h["index"] for h in hits]}


# ----------------------------------------------------------------------------------------------------------------------
# Edits. Each returns (new text or None, problems). Problems are complete sentences for the analyst.

def _entry_at(parsed: dict[str, Any], acl: str, index: int, expect_text: str | None) -> tuple[dict | None, list[str]]:
    a = parsed["acls"].get(acl)
    if a is None:
        return None, [f"Access-list {acl} is not in this configuration. Present: {', '.join(sorted(parsed['acls'])) or 'none'}."]
    e = next((x for x in a["entries"] if x["index"] == index), None)
    if e is None:
        return None, [f"Access-list {acl} has {len(a['entries'])} entries; there is no entry {index}."]
    if expect_text is not None and normalise(expect_text) not in (normalise(e["text"]), normalise(e["body"])):
        return None, [f"Entry {index} of {acl} reads '{e['body']}', not '{expect_text}'. The configuration may have "
                      "changed since the entry was chosen; pick it again."]
    return e, []


def delete_entry(text: str, acl: str, index: int, expect_text: str | None = None) -> tuple[str | None, list[str]]:
    """Remove exactly one extended/standard entry (never a remark, never a whole access-list)."""
    if not is_asa(text):
        return None, ["This device is not a Cisco ASA; access-list entry edits apply to ASA configurations only."]
    parsed = parse(text)
    entry, problems = _entry_at(parsed, acl, index, expect_text)
    if problems:
        return None, problems
    lines, nl = _lines(text)
    assert lines[entry["line_no"] - 1].strip() == entry["text"]
    del lines[entry["line_no"] - 1]
    return nl.join(lines), []


def _address_token(value: str, parsed: dict[str, Any], role: str) -> tuple[str | None, str | None]:
    """Validate one source/destination in the restricted grammar; returns (canonical token, problem)."""
    v = re.sub(r"\s+", " ", (value or "").strip())
    if v in ("any", "any4"):
        return v, None
    m = re.fullmatch(r"host (\d+\.\d+\.\d+\.\d+)", v)
    if m:
        try:
            ipaddress.IPv4Address(m.group(1))
        except ValueError:
            return None, f"The {role} host address {m.group(1)!r} is not a valid IPv4 address."
        return v, None
    m = re.fullmatch(r"(object|object-group) (\S+)", v)
    if m:
        known = parsed["objects"] if m.group(1) == "object" else parsed["object_groups"]
        if m.group(2) not in known:
            return None, (f"The {role} {m.group(1)} {m.group(2)!r} does not exist on this device. Known: "
                          f"{', '.join(known) or 'none'}.")
        return v, None
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", v)
    if m:
        try:
            ipaddress.IPv4Network((m.group(1), m.group(2)), strict=False)
        except ValueError:
            return None, f"The {role} network {v!r} is not a valid address and mask."
        return v, None
    return None, (f"The {role} {value!r} is not in the supported form: any | host A.B.C.D | object NAME | "
                  "object-group NAME | A.B.C.D M.M.M.M.")


def build_entry(acl: str, spec: dict[str, Any], parsed: dict[str, Any]) -> tuple[str | None, list[str]]:
    """The exact `access-list … extended …` line for a narrow new entry, or the problems with the request."""
    problems: list[str] = []
    if not NAME.match(acl or ""):
        problems.append(f"Access-list name {acl!r} is not valid.")
    action = str(spec.get("action") or "").lower()
    if action not in ("permit", "deny"):
        problems.append("The action must be permit or deny.")
    protocol = str(spec.get("protocol") or "").lower()
    if protocol not in PROTOCOLS:
        problems.append(f"The protocol must be one of {', '.join(PROTOCOLS)}.")
    src, p = _address_token(str(spec.get("source") or ""), parsed, "source")
    if p: problems.append(p)
    dst, p = _address_token(str(spec.get("destination") or ""), parsed, "destination")
    if p: problems.append(p)
    port = spec.get("port")
    port_text = ""
    if port not in (None, ""):
        if protocol not in ("tcp", "udp"):
            problems.append("A destination port is only valid with tcp or udp.")
        else:
            ptxt = str(port).strip().lower()
            if ptxt.isdigit() and 1 <= int(ptxt) <= 65535:
                port_text = f" eq {int(ptxt)}"
            elif ptxt in PORT_NAMES:
                port_text = f" eq {ptxt}"
            else:
                problems.append(f"Port {port!r} must be a number 1–65535 or one of {', '.join(sorted(PORT_NAMES))}.")
    elif protocol in ("tcp", "udp"):
        problems.append("A narrow tcp/udp entry needs a destination port (the release does not write any-port entries).")
    if src == "any" and dst == "any":
        problems.append("A new entry must be narrow: source and destination cannot both be any.")
    if problems:
        return None, problems
    return f"access-list {acl} extended {action} {protocol} {src} {dst}{port_text}", []


def insert_entry(text: str, acl: str, position: str, anchor_index: int | None, spec: dict[str, Any],
                 anchor_text: str | None = None) -> tuple[str | None, list[str]]:
    """Insert one new narrow entry `before` or `after` entry `anchor_index` of `acl`, or at its `end`.
    The access-list must already exist and be applied (access-group); the new line must not duplicate an entry."""
    if not is_asa(text):
        return None, ["This device is not a Cisco ASA; access-list entry edits apply to ASA configurations only."]
    parsed = parse(text)
    a = parsed["acls"].get(acl)
    if a is None:
        return None, [f"Access-list {acl} is not in this configuration. Present: {', '.join(sorted(parsed['acls'])) or 'none'}. "
                      "This release inserts into existing, applied access-lists only."]
    if not a["bindings"]:
        return None, [f"Access-list {acl} is not applied with access-group, so an entry in it would decide nothing."]
    new_line, problems = build_entry(acl, spec, parsed)
    if problems:
        return None, problems
    if any(normalise(e["text"]) == normalise(new_line) for e in a["entries"]):
        return None, [f"Access-list {acl} already contains exactly this entry."]
    lines, nl = _lines(text)
    if position in ("before", "after"):
        if anchor_index is None:
            return None, [f"Choose the entry to insert {position}."]
        entry, problems = _entry_at(parsed, acl, anchor_index, anchor_text)
        if problems:
            return None, problems
        at = entry["line_no"] - 1 + (1 if position == "after" else 0)
    elif position == "end":
        at = a["entries"][-1]["line_no"] if a["entries"] else a["last_line"]
    else:
        return None, ["The position must be before, after or end."]
    lines.insert(at, new_line)
    return nl.join(lines), []


def move_entry(text: str, acl: str, index: int, target_index: int, expect_text: str | None = None,
               target_text: str | None = None) -> tuple[str | None, list[str]]:
    """Move an existing entry so that it sits immediately BEFORE `target_index` (the deciding deny), keeping its text
    exactly. Only a later entry can be moved up (index > target_index); both entries are re-checked against the
    configuration so a stale choice is refused. Moving an existing entry changes the order for every flow it matches,
    not only the tested one — the candidate comparison is what shows that."""
    if not is_asa(text):
        return None, ["This device is not a Cisco ASA; access-list entry edits apply to ASA configurations only."]
    parsed = parse(text)
    entry, problems = _entry_at(parsed, acl, index, expect_text)
    if problems:
        return None, problems
    target, problems = _entry_at(parsed, acl, target_index, target_text)
    if problems:
        return None, problems
    if index == target_index:
        return None, ["Choose two different entries: the one to move and the one it goes above."]
    if index < target_index:
        return None, [f"Entry {index} already comes before entry {target_index}; this release only moves a later entry up."]
    lines, nl = _lines(text)
    assert lines[entry["line_no"] - 1].strip() == entry["text"] and lines[target["line_no"] - 1].strip() == target["text"]
    moved = lines.pop(entry["line_no"] - 1)
    lines.insert(target["line_no"] - 1, moved)            # target's line number is unchanged: the moved line was after it
    return nl.join(lines), []


def set_action(text: str, acl: str, index: int, action: str, expect_text: str | None = None) -> tuple[str | None, list[str]]:
    """Change one entry's permit/deny and nothing else: every other field of the line is kept verbatim."""
    if not is_asa(text):
        return None, ["This device is not a Cisco ASA; access-list entry edits apply to ASA configurations only."]
    action = str(action or "").lower()
    if action not in ("permit", "deny"):
        return None, ["The action must be permit or deny."]
    parsed = parse(text)
    entry, problems = _entry_at(parsed, acl, index, expect_text)
    if problems:
        return None, problems
    if entry["kind"] not in ("extended", "standard"):
        return None, [f"Entry {index} of {acl} is a {entry['kind']} entry; only extended and standard entries can change action."]
    if entry["action"] == action:
        return None, [f"Entry {index} of {acl} is already a {action}."]
    lines, nl = _lines(text)
    raw = lines[entry["line_no"] - 1]
    assert raw.strip() == entry["text"]
    new_raw = re.sub(rf"(\b{entry['kind']}\s+){entry['action']}\b", rf"\g<1>{action}", raw, count=1)
    if new_raw == raw:
        return None, [f"Entry {index} of {acl} is in a form this release cannot rewrite safely: {entry['text']}"]
    lines[entry["line_no"] - 1] = new_raw
    return nl.join(lines), []


def changed_rule(text: str, acl: str, index: int, action: str) -> str | None:
    """The complete rule as it would read after set_action (for previews and wording), or None."""
    new, problems = set_action(text, acl, index, action)
    if problems:
        return None
    return next((e["text"] for e in parse(new)["acls"][acl]["entries"] if e["index"] == index), None)


def summary(parsed: dict[str, Any]) -> dict[str, Any]:
    """The read-only view the Simulation Lab form and the AI vocabulary share."""
    return {"platform": parsed["platform"],
            "acls": [{"name": a["name"], "bindings": [{k: b[k] for k in ("direction", "nameif", "interface")} for b in a["bindings"]],
                      "entries": [{"index": e["index"], "line_no": e["line_no"], "text": e["text"], "body": e["body"],
                                   "action": e["action"], "fields": e["fields"]} for e in a["entries"]],
                      "remarks": a["remarks"]} for a in parsed["acls"].values()],
            "objects": parsed["objects"], "object_groups": parsed["object_groups"],
            "nameifs": parsed["nameifs"], "protocols": list(PROTOCOLS), "port_names": sorted(PORT_NAMES)}


# ----------------------------------------------------------------------------------------------------------------------
# Static reading of an access-list for ONE flow: does an entry match it (True), definitely not (False), or can the model
# not say (None)? Used only to ask whether a LATER permit would take a flow that a verified earlier deny decided.
# Anything this reader does not understand is None, and None keeps the plain explicit-deny finding.

def _objects(text: str) -> tuple[dict[str, list[ipaddress.IPv4Network] | None], dict[str, list[str] | None], dict[str, dict | None]]:
    """network objects → networks (None = form not modelled, e.g. fqdn/range); network object-groups → member tokens;
    service object-groups → {"protocols": {...}, "ports": [(lo, hi)...]} or None when the group has unmodelled members."""
    lines, _ = _lines(text)
    nets: dict[str, list | None] = {}
    groups: dict[str, list | None] = {}
    services: dict[str, dict | None] = {}
    cur = None; kind = None
    for raw in lines:
        line = raw.rstrip()
        if not line.startswith(" "):
            cur = kind = None
            m = re.match(r"^object network (\S+)$", line)
            if m: cur, kind = m.group(1), "net"; nets.setdefault(cur, []); continue
            m = re.match(r"^object-group network (\S+)$", line)
            if m: cur, kind = m.group(1), "grp"; groups.setdefault(cur, []); continue
            m = re.match(r"^object-group service (\S+)(?: (tcp|udp|tcp-udp))?$", line)
            if m:
                cur, kind = m.group(1), "svc"
                protos = {"tcp": {"tcp"}, "udp": {"udp"}, "tcp-udp": {"tcp", "udp"}}.get(m.group(2) or "", None)
                services[cur] = {"protocols": protos, "ports": []} if protos else None
                continue
            m = re.match(r"^object service (\S+)$", line)
            if m: cur, kind = m.group(1), "svcobj"; services.setdefault(cur, None); continue
            continue
        body = line.strip()
        if kind == "net" and nets.get(cur) is not None:
            m = re.match(r"^host (\d+\.\d+\.\d+\.\d+)$", body) or re.match(r"^subnet (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)$", body)
            if m:
                try:
                    nets[cur].append(ipaddress.IPv4Network(m.group(1) if len(m.groups()) == 1 else (m.group(1), m.group(2)), strict=False))
                except ValueError:
                    nets[cur] = None
            elif body.startswith(("description", "nat ")):
                pass
            else:
                nets[cur] = None                                 # range, fqdn, …: not modelled
        elif kind == "grp" and groups.get(cur) is not None:
            if body.startswith("network-object ") or body.startswith("group-object "):
                groups[cur].append(body)
            elif not body.startswith("description"):
                groups[cur] = None
        elif kind == "svc" and services.get(cur) is not None:
            m = re.match(r"^port-object eq (\S+)$", body) or re.match(r"^port-object range (\S+) (\S+)$", body)
            if m:
                ports = [_port_number(x) for x in m.groups()]
                if any(x is None for x in ports):
                    services[cur] = None
                else:
                    services[cur]["ports"].append((ports[0], ports[-1]))
            elif not body.startswith("description"):
                services[cur] = None
    return nets, groups, services


def _port_number(token: str) -> int | None:
    t = str(token).strip().lower()
    if t.isdigit() and 0 <= int(t) <= 65535:
        return int(t)
    return PORT_NAMES.get(t)


def _resolve_address(token: str, nets, groups, seen: frozenset = frozenset()) -> list[ipaddress.IPv4Network] | None:
    """The networks an address token stands for, or None when any part is not modelled."""
    t = re.sub(r"\s+", " ", token.strip())
    if t in ("any", "any4"):
        return [ipaddress.IPv4Network("0.0.0.0/0")]
    m = re.fullmatch(r"host (\d+\.\d+\.\d+\.\d+)", t)
    if m:
        try: return [ipaddress.IPv4Network(m.group(1))]
        except ValueError: return None
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", t)
    if m:
        try: return [ipaddress.IPv4Network((m.group(1), m.group(2)), strict=False)]
        except ValueError: return None
    m = re.fullmatch(r"object (\S+)", t)
    if m:
        return nets.get(m.group(1))
    m = re.fullmatch(r"object-group (\S+)", t)
    if m:
        name = m.group(1)
        if name in seen or groups.get(name) is None:
            return None
        out: list[ipaddress.IPv4Network] = []
        for member in groups[name]:
            mm = re.fullmatch(r"network-object (.+)", member) or re.fullmatch(r"group-object (\S+)", member)
            inner = member.split(None, 1)[1] if member.startswith("network-object ") else f"object-group {member.split()[1]}"
            part = _resolve_address(inner, nets, groups, seen | {name})
            if part is None:
                return None
            out.extend(part)
        return out
    return None                                                  # interface NAMEIF, IPv6, …


def _port_matches(spec: str | None, port: int | None, protocol: str, services) -> bool | None:
    if not spec:
        return True
    if port is None:
        return None
    toks = spec.split()
    if toks[0] in ("eq", "lt", "gt", "neq") and len(toks) == 2:
        n = _port_number(toks[1])
        if n is None:
            return None
        return {"eq": port == n, "lt": port < n, "gt": port > n, "neq": port != n}[toks[0]]
    if toks[0] == "range" and len(toks) == 3:
        lo, hi = _port_number(toks[1]), _port_number(toks[2])
        return None if lo is None or hi is None else lo <= port <= hi
    if toks[0] == "object-group" and len(toks) == 2:
        svc = services.get(toks[1])
        if not svc or protocol not in svc["protocols"]:
            return None
        return any(lo <= port <= hi for lo, hi in svc["ports"])
    return None


def entry_matches(entry: dict, flow: dict, nets, groups, services) -> tuple[bool | None, list[str]]:
    """(verdict, how) for one extended entry against one flow {src, dst, protocol, port}. `how` says what each side
    resolved to, for the overlap description; it is only meaningful when the verdict is True."""
    f = entry.get("fields")
    if entry.get("kind") != "extended" or f is None:
        return None, ["entry form not modelled"]
    if "inactive" in (f.get("flags") or []):
        return False, ["entry is inactive"]
    proto = str(flow.get("protocol") or "").lower()
    if f["protocol"] not in ("ip", "tcp", "udp", "icmp"):
        return None, [f"protocol {f['protocol']} not modelled"]
    if f["protocol"] != "ip" and f["protocol"] != proto:
        return False, [f"protocol {f['protocol']} ≠ {proto}"]
    how: list[str] = []
    for side, key in (("source", "src"), ("destination", "dst")):
        nets_for = _resolve_address(f[side], nets, groups)
        if nets_for is None:
            return None, [f"{side} {f[side]} not modelled"]
        try:
            ip = ipaddress.IPv4Address(str(flow.get(key)))
        except ValueError:
            return None, [f"{side} address of the flow unknown"]
        hit = next((n for n in nets_for if ip in n), None)
        if hit is None:
            return False, [f"{side} {f[side]} does not contain {ip}"]
        plain = f[side] in ("any", "any4") or f[side].startswith("host ") or hit.prefixlen == 32
        how.append(f"{side} {f[side]}" + ("" if plain else f" ({hit} contains {ip})"))
    if f["protocol"] in ("tcp", "udp") or (f["protocol"] == "ip" and f.get("destination_port")):
        port = flow.get("port")
        pm = _port_matches(f.get("destination_port"), None if port is None else int(port), proto, services)
        if pm is None:
            return None, [f"port {f.get('destination_port')} not modelled"]
        if not pm:
            return False, [f"port {f['destination_port']} ≠ {port}"]
        if f.get("destination_port"):
            how.append(f"destination port {f['destination_port']} matches {port}")
        if f.get("source_port"):
            return None, ["source port conditions not modelled"]
    elif f["protocol"] == "icmp" and f.get("trailing"):
        return None, ["icmp type/code conditions not modelled"]
    how.append("protocol " + ("ip (any protocol)" if f["protocol"] == "ip" else f["protocol"]))
    return True, how


# FLOW: The Cisco counterpart of the policy-order check: after a verified deciding deny, does a later entry of the
# same access-list permit this flow? It first confirms its own reading agrees that the deny is the first match,
# and gives no answer when an entry involved cannot be read from the configuration.
def later_permit(text: str, acl_name: str, deciding_index: int, flow: dict) -> dict[str, Any]:
    """Given a VERIFIED deciding deny at `deciding_index` of `acl_name`, ask the configuration whether a later entry of
    the same access-list is a definite match for the flow with action permit.
    status: found      → `permit` (entry), `between` (later denies that also match), `deciding_how`, `permit_how`
            cross_check_failed → the static reader does not agree that the deciding entry is the first match
            not_modelled → an entry at or after the deciding one cannot be read statically (named in `reason`)
            none       → no later permit matches this flow"""
    parsed = parse(text)
    acl = parsed["acls"].get(acl_name)
    if acl is None:
        return {"status": "cross_check_failed", "reason": f"access-list {acl_name} not found"}
    nets, groups, services = _objects(text)
    verdicts: dict[int, tuple[bool | None, list[str]]] = {e["index"]: entry_matches(e, flow, nets, groups, services) for e in acl["entries"]}
    entries = {e["index"]: e for e in acl["entries"]}
    if deciding_index not in entries:
        return {"status": "cross_check_failed", "reason": f"entry {deciding_index} not in access-list {acl_name}"}
    for i in range(1, deciding_index):
        v, how = verdicts[i]
        if v is None:
            return {"status": "not_modelled", "reason": f"entry {i} ({entries[i]['body']}) cannot be read statically: {how[0]}"}
        if v is True:
            return {"status": "cross_check_failed", "reason": f"the static reader has entry {i} ({entries[i]['body']}) matching the flow before entry {deciding_index}"}
    v, deciding_how = verdicts[deciding_index]
    if v is not True:
        return {"status": "cross_check_failed", "reason": f"the static reader does not have entry {deciding_index} matching the flow ({deciding_how[0]})"}
    if entries[deciding_index]["action"] != "deny":
        return {"status": "cross_check_failed", "reason": f"entry {deciding_index} is not a deny"}
    between: list[dict] = []
    for i in sorted(k for k in entries if k > deciding_index):
        v, how = verdicts[i]
        if v is None:
            return {"status": "not_modelled", "reason": f"entry {i} ({entries[i]['body']}) cannot be read statically: {how[0]}", "between": between}
        if v is True:
            if entries[i]["action"] == "permit":
                e = entries[i]
                return {"status": "found", "permit": {"index": e["index"], "line_no": e["line_no"], "body": e["body"], "text": e["text"]},
                        "between": between, "deciding_how": deciding_how, "permit_how": how}
            between.append({"index": i, "body": entries[i]["body"]})
    return {"status": "none", "reason": "no later entry of the access-list permits this flow", "between": between}


# ----------------------------------------------------------------------------------------------------------------------
# Findings: from the engine's filter evidence to an exact entry of the uploaded configuration.

def _rows_of(policy: dict) -> tuple[str | None, Any]:
    """(Filter_Name, Line_Content) from the stored lookup rows, falling back to the lookup's own fields."""
    lookup = policy.get("lookup") or {}
    rows = [r for r in (policy.get("evidence") or []) if isinstance(r, dict)]
    row = rows[0] if rows else {}
    return (row.get("Filter_Name") or lookup.get("filter")), (row.get("Line_Content") if rows else lookup.get("line"))


# FLOW: Turns "denied at this firewall" into "denied by entry N of access-list X", for Cisco ASA and for IOS
# routers alike (ios_acl supplies the IOS reader and has no refine function of its own). When the entry cannot
# be verified, the finding says so in words.
def refine_finding(finding: dict, configs: dict[str, str]) -> dict | None:
    """For an allowed connection denied at a Cisco ASA filter step: name the exact entry when the engine's
    Line_Content maps onto exactly one entry of the uploaded access-list (type `policy_deny`, policy id `ACL#index`),
    or say plainly that the deciding entry is unverified. Returns None when the finding is not about an ASA filter
    decision, so the caller keeps it unchanged."""
    if finding.get("type") not in ("no_policy_permits", "policy_deny"):
        return None
    ev = finding.get("evidence") or {}
    point, policy = ev.get("decision_point") or {}, ev.get("policy") or {}
    node = str(point.get("node") or "").lower()
    text = configs.get(node)
    if not node or text is None or str(point.get("action") or "").upper() != "DENIED":
        return None
    from app.services import ios_acl
    if is_asa(text):
        platform, reader, kind_text = "asa", _asa_reader, "access-list"
    elif ios_acl.is_ios(text):
        platform, reader, kind_text = "ios", ios_acl, "router access-list"
    else:
        return None
    if policy.get("policy_id") and "#" not in str(policy["policy_id"]):
        return None  # a FortiOS-style verified policy; not ours
    parsed = reader.parse(text)
    filter_name, line_content = _rows_of(policy)
    answered = bool([r for r in (policy.get("evidence") or []) if isinstance(r, dict)])
    match = reader.match_entry(parsed, filter_name, line_content)
    if match["status"] == "implicit" and not answered:
        match = {"status": "unanswered", "entry": None, "acl": filter_name, "line_content": line_content}
    codes = list(ev.get("requirement_codes") or [])
    code = codes[0] if codes else ""
    flow = ev.get("flow") or {}
    port = "" if flow.get("port") in (None, "") else f"/{flow['port']}"
    flow_text = f"{flow.get('src_label') or flow.get('src')} → {flow.get('dst_label') or flow.get('dst')} {flow.get('protocol')}{port}".strip()
    name = node.upper()
    acl_name = match.get("acl") or filter_name
    bindings = [b for b in parsed["bindings"] if b["acl"] == acl_name]
    where = (f" (applied {bindings[0]['direction']} on {bindings[0]['nameif']})" if bindings else "")
    lookup_status = (policy.get("lookup") or {}).get("status")
    base_entry = {"platform": platform, "acl": acl_name, "status": match["status"], "line_content": line_content,
                  "filter_name": filter_name, "lookup_status": lookup_status, "bindings": bindings}
    if match["status"] == "verified" and lookup_status == "verified":
        e = match["entry"]
        pid = f"{acl_name}#{e['index']}"
        verified = {**finding, "type": "policy_deny",
                    "evidence": {**ev, "policy": {**policy, "policy_id": pid, "policy_name": e["body"]},
                                 "acl_entry": {**base_entry, "verified": True, "index": e["index"], "line_no": e["line_no"],
                                               "text": e["text"], "body": e["body"], "action": e["action"]}},
                    "grouping_key": f"{node}:acl:{pid}",
                    "title": f"Required access blocked by a{'n' if platform == 'asa' else ''} {kind_text} entry",
                    "summary": (f"{code}: {flow_text} is blocked at {name} by {kind_text} {acl_name} entry {e['index']}"
                                f"{where}: {e['body']}.")}
        if e["action"] != "deny":
            return verified
        # Rule order: would a LATER entry of the same access-list permit this exact flow? Only a definite static answer
        # changes the finding; anything the reader cannot model keeps the plain explicit-deny finding.
        from app.services.masked import static_flow
        order = (later_permit if platform == "asa" else ios_acl.later_permit)(text, acl_name, e["index"], static_flow(flow, point.get("packet")))
        verified["evidence"]["acl_entry"]["later_permit"] = {"status": order["status"], **({"reason": order["reason"]} if order.get("reason") else {})}
        if order["status"] != "found":
            return verified
        y = order["permit"]
        between = order.get("between") or []
        between_text = (f" Entr{'y' if len(between) == 1 else 'ies'} {', '.join(str(b['index']) for b in between)} between them also match"
                        f"{'es' if len(between) == 1 else ''} and den{'ies' if len(between) == 1 else 'y'} it.") if between else ""
        overlap = (f"For this flow both entries match: entry {e['index']} on " + ", ".join(order["deciding_how"]) +
                   f"; entry {y['index']} on " + ", ".join(order["permit_how"]) + ".")
        verified["evidence"]["acl_order"] = {
            "firewall": node, "acl": acl_name, "deciding": {"index": e["index"], "body": e["body"], "action": "deny", "how": order["deciding_how"]},
            "later_permit": {"index": y["index"], "body": y["body"], "action": "permit", "how": order["permit_how"]},
            "between": between, "overlap": overlap, "verified": True,
            "platform": platform, "binding": bindings[0] if bindings else None,
            "why": (f"{'ASA' if platform == 'asa' else 'IOS'} evaluates the entries of {acl_name}{where} in order and the first match decides, "
                    f"so entry {e['index']} wins and entry {y['index']} is never reached for this flow."),
            "candidate_repairs": [f"remove entry {e['index']}", f"insert a permit for exactly this flow before entry {e['index']}",
                                  f"move entry {y['index']} above entry {e['index']} (affects every flow entry {y['index']} matches)",
                                  f"change entry {e['index']} to permit (affects every flow entry {e['index']} matches)"],
            "source": "traffic analysis (verified deciding entry) + static reading of the access-list for this flow"}
        verified["grouping_key"] = f"{node}:acl-order:{acl_name}#{e['index']}:{y['index']}"
        verified["title"] = f"Required access blocked by {kind_text} order"
        verified["summary"] = (f"{code}: {flow_text} is blocked at {name} by {kind_text} {acl_name} entry {e['index']}{where}: {e['body']}. "
                               f"A later entry, {y['index']}: {y['body']}, also matches this flow and would permit it, but entry {e['index']} "
                               f"comes first and the first match decides, so entry {y['index']} is never reached.{between_text} {overlap} "
                               f"Candidate repairs in Simulation Lab: remove entry {e['index']}, or insert a permit for exactly this flow "
                               f"before it; simulate and compare every requirement before and after.")
        return verified
    if match["status"] == "implicit":
        return {**finding, "evidence": {**ev, "acl_entry": {**base_entry, "verified": False, "index": None,
                                                              "reason": "no entry of the access-list matched the flow (implicit deny)"}},
                "title": f"Required access blocked: no {kind_text} entry permits it",
                "summary": (f"{code}: {flow_text} is blocked at {name}: no entry of {kind_text} {acl_name}{where} permits "
                            "it, so the access-list's implicit deny applies.")}
    reasons = {"no_acl": f"the engine named filter {filter_name!r}, which is not an access-list of the uploaded configuration",
               "unanswered": "the engine did not report which entry decided (no filter lookup rows)",
               "no_match": f"the engine's deciding line {str(line_content)!r} matches no entry of access-list {acl_name}",
               "ambiguous": f"the engine's deciding line matches entries {match.get('candidates')} of access-list {acl_name}"}
    reason = reasons.get(match["status"], f"the deciding entry lookup was {lookup_status or 'not available'}")
    if match["status"] == "verified":   # the text maps, but the lookup itself was not the exact pinned packet
        reason = f"the lookup was {lookup_status or 'not verified'} for this exact flow"
    return {**finding, "type": "no_policy_permits",
            "evidence": {**ev, "acl_entry": {**base_entry, "verified": False, "index": None, "reason": reason,
                                             "candidates": match.get("candidates") or []}},
            "grouping_key": None,
            "title": f"Traffic denied at {name}; deciding ACL entry unverified",
            "summary": (f"{code}: {flow_text} is denied at {name} by {kind_text} {acl_name}{where} (in {point.get('input_interface')}, out "
                        f"{point.get('output_interface')}), but the deciding entry could not be verified: "
                        f"{reason}. Choose the entry manually in Simulation Lab.")}


class _asa_reader:  # the ASA functions of this module, under the same names ios_acl uses
    parse = staticmethod(parse)
    match_entry = staticmethod(match_entry)


def refine_findings(findings: list[dict], configs: dict[str, str], diagnostics: dict | None = None) -> list[dict]:
    """Every finding unchanged except ASA filter denials, which are refined as above. `diagnostics` records what
    happened per requirement (verified / unverified and why) for the run's diagnostics block."""
    out = []
    diag = diagnostics if diagnostics is not None else {}
    diag.setdefault("asa_acl", [])
    for f in findings:
        refined = refine_finding(f, configs)
        if refined is None:
            out.append(f); continue
        entry = refined["evidence"]["acl_entry"]
        diag["asa_acl"].append({"requirement": (refined["evidence"].get("requirement_codes") or [""])[0],
                                "firewall": str((refined["evidence"].get("decision_point") or {}).get("node")),
                                "acl": entry.get("acl"), "status": entry.get("status"), "verified": entry.get("verified"),
                                "index": entry.get("index"), "reason": entry.get("reason"),
                                **({"later_permit": entry["later_permit"]} if entry.get("later_permit") else {})})
        out.append(refined)
    return out
