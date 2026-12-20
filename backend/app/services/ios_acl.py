"""Cisco IOS named extended access-lists on routers: read them from an uploaded configuration, map the engine's filter
evidence onto the exact entry, and remove one verified entry (the only edit in this release).

    ip access-list extended NAME
     [SEQ] {permit | deny} PROTOCOL SOURCE [PORTS] DESTINATION [PORTS] [icmp-type] [log] [established]
    interface Ethernet0/2
     ip access-group NAME {in | out}

IOS evaluates the entries in order, first match wins, implicit deny at the end. Numbered access-lists (`access-list 101 …`)
and standard lists are read for display and matching but not edited here. Sources and destinations use wildcard masks.
"""
from __future__ import annotations

import re
from typing import Any

from app.services.asa_acl import IMPLICIT, _lines, normalise

IOS_HEADER = re.compile(r"^(version \d|Current configuration|Building configuration|hostname \S+)", re.M)
BLOCK = re.compile(r"^ip access-list (?P<kind>extended|standard) (?P<name>\S+)\s*$")
NUMBERED = re.compile(r"^access-list (?P<name>\d+) (?P<body>(?:permit|deny|remark) .*)$")
BINDING = re.compile(r"^ ip access-group (?P<acl>\S+) (?P<direction>in|out)\s*$")
SEQ = re.compile(r"^(?P<seq>\d+) (?P<rest>.*)$")


def is_ios(text: str) -> bool:
    """A Cisco IOS configuration: not an ASA, not FortiOS, and shaped like IOS running-config."""
    from app.services.asa_acl import is_asa
    from app.services.config_edit import is_fortios
    t = text or ""
    return bool(IOS_HEADER.search(t)) and not is_asa(t) and not is_fortios(t) and "interface " in t


def _fields(body: str) -> dict[str, Any] | None:
    """Best-effort split of an extended entry body (after any sequence number)."""
    toks = body.split()
    if len(toks) < 4 or toks[0] not in ("permit", "deny"):
        return None
    i = 1
    proto = toks[i]; i += 1
    if proto in ("object-group",):
        return None

    def address() -> str | None:
        nonlocal i
        if i >= len(toks):
            return None
        t = toks[i]
        if t == "any":
            i += 1; return t
        if t == "host" and i + 1 < len(toks):
            v = f"host {toks[i + 1]}"; i += 2; return v
        if t in ("object-group",) and i + 1 < len(toks):
            v = f"{t} {toks[i + 1]}"; i += 2; return v
        if i + 1 < len(toks) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", t) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", toks[i + 1]):
            v = f"{t} {toks[i + 1]}"; i += 2; return v
        return None

    def ports() -> str:
        nonlocal i
        if i < len(toks) and toks[i] in ("eq", "lt", "gt", "neq") and i + 1 < len(toks):
            v = f"{toks[i]} {toks[i + 1]}"; i += 2; return v
        if i < len(toks) and toks[i] == "range" and i + 2 < len(toks):
            v = " ".join(toks[i:i + 3]); i += 3; return v
        return ""

    src = address()
    if src is None:
        return None
    src_port = ports()
    dst = address()
    if dst is None:
        return None
    dst_port = ports()
    rest = toks[i:]
    return {"action": toks[0], "protocol": proto, "source": src, "source_port": src_port or None, "destination": dst,
            "destination_port": dst_port or None, "flags": [t for t in rest if t in ("log", "log-input", "established")],
            "trailing": " ".join(rest) or None}


def parse(text: str) -> dict[str, Any]:
    """Named (block form) and numbered access-lists with ordered entries (file order), plus interface bindings."""
    lines, _ = _lines(text)
    acls: dict[str, dict[str, Any]] = {}
    bindings: list[dict[str, str]] = []
    cur_acl = None
    cur_if = None
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip()
        if line and not line[0].isspace():
            cur_acl = cur_if = None
            m = BLOCK.match(line)
            if m:
                cur_acl = acls.setdefault(m.group("name"), {"name": m.group("name"), "kind": m.group("kind"), "form": "named",
                                                             "entries": [], "remarks": [], "first_line": number, "last_line": number})
                continue
            m = NUMBERED.match(line)
            if m:
                acl = acls.setdefault(m.group("name"), {"name": m.group("name"), "kind": "numbered", "form": "numbered",
                                                        "entries": [], "remarks": [], "first_line": number, "last_line": number})
                acl["last_line"] = number
                body = m.group("body")
                if body.startswith("remark"):
                    acl["remarks"].append({"line_no": number, "text": line.strip()})
                else:
                    acl["entries"].append({"index": len(acl["entries"]) + 1, "line_no": number, "text": line.strip(), "kind": "numbered",
                                           "body": body, "action": body.split()[0], "seq": None, "fields": _fields(body)})
                continue
            if line.startswith("interface "):
                cur_if = line.split(None, 1)[1].strip()
            continue
        if cur_acl is not None:
            body = line.strip()
            if not body:
                continue
            cur_acl["last_line"] = number
            seq = None
            m = SEQ.match(body)
            if m:
                seq, body = int(m.group("seq")), m.group("rest")
            if body.startswith("remark"):
                cur_acl["remarks"].append({"line_no": number, "text": line.strip()})
                continue
            if body.split()[0] not in ("permit", "deny"):
                continue                                       # evaluate / other sub-commands: not entries
            cur_acl["entries"].append({"index": len(cur_acl["entries"]) + 1, "line_no": number, "text": line.strip(), "kind": cur_acl["kind"],
                                       "body": body, "action": body.split()[0], "seq": seq,
                                       "fields": _fields(body) if cur_acl["kind"] == "extended" else None})
        elif cur_if is not None:
            m = BINDING.match(line)
            if m:
                bindings.append({"acl": m.group("acl"), "direction": m.group("direction"), "interface": cur_if, "nameif": cur_if})
    for acl in acls.values():
        acl["bindings"] = [b for b in bindings if b["acl"] == acl["name"]]
    return {"platform": "ios" if is_ios(text) else "other", "acls": acls, "bindings": bindings, "nameifs": {},
            "objects": [], "object_groups": []}


# FLOW: The IOS half of the rule-to-line mapping. asa_acl.refine_finding calls this for router access-lists, so
# both Cisco platforms follow the same verified / unverified rules.
def match_entry(parsed: dict[str, Any], filter_name: Any, line_content: Any) -> dict[str, Any]:
    """Same contract as asa_acl.match_entry: verified / implicit / no_acl / no_match / ambiguous. The engine reports an
    IOS line as its body ('deny icmp host A host B'), with or without the sequence number."""
    name = str(filter_name or "").strip()
    content = normalise(line_content)
    content_noseq = re.sub(r"^\d+ ", "", content)
    if content in IMPLICIT or str(line_content).strip().lower() in IMPLICIT:
        return {"status": "implicit", "entry": None, "acl": name or None, "line_content": line_content}
    acl = parsed["acls"].get(name)
    if acl is None:
        candidates = [a for a in parsed["acls"] if name and (name == a or name.endswith(a) or a.endswith(name))]
        if len(candidates) != 1:
            return {"status": "no_acl", "entry": None, "acl": name or None, "line_content": line_content}
        name, acl = candidates[0], parsed["acls"][candidates[0]]
    hits = []
    for e in acl["entries"]:
        forms = {normalise(e["text"]), normalise(e["body"]), re.sub(r"^\d+ ", "", normalise(e["text"]))}
        if content in forms or content_noseq in forms:
            hits.append(e)
    if len(hits) == 1:
        return {"status": "verified", "entry": hits[0], "acl": name, "line_content": line_content}
    return {"status": "ambiguous" if hits else "no_match", "entry": None, "acl": name, "line_content": line_content,
            "candidates": [h["index"] for h in hits]}


def delete_entry(text: str, acl: str, index: int, expect_text: str | None = None) -> tuple[str | None, list[str]]:
    """Remove exactly one entry of a named extended access-list (block form). Numbered and standard lists are refused."""
    if not is_ios(text):
        return None, ["This device is not a Cisco IOS router; router access-list edits apply to IOS configurations only."]
    parsed = parse(text)
    a = parsed["acls"].get(acl)
    if a is None:
        return None, [f"Access-list {acl} is not in this configuration. Present: {', '.join(sorted(parsed['acls'])) or 'none'}."]
    if a["form"] != "named" or a["kind"] != "extended":
        return None, [f"Access-list {acl} is a {a['kind']} list; this release edits named extended access-lists only."]
    e = next((x for x in a["entries"] if x["index"] == index), None)
    if e is None:
        return None, [f"Access-list {acl} has {len(a['entries'])} entries; there is no entry {index}."]
    if expect_text is not None and normalise(expect_text) not in (normalise(e["text"]), normalise(e["body"])):
        return None, [f"Entry {index} of {acl} reads '{e['body']}', not '{expect_text}'. The configuration may have changed since the "
                      "entry was chosen; pick it again."]
    lines, nl = _lines(text)
    assert lines[e["line_no"] - 1].strip() == e["text"]
    del lines[e["line_no"] - 1]
    return nl.join(lines), []


def summary(parsed: dict[str, Any]) -> dict[str, Any]:
    """The read-only view the Simulation Lab form and the AI vocabulary share (same shape as asa_acl.summary)."""
    return {"platform": parsed["platform"],
            "acls": [{"name": a["name"], "kind": a["kind"], "form": a["form"],
                      "bindings": [{"direction": b["direction"], "nameif": b["interface"], "interface": b["interface"]} for b in a["bindings"]],
                      "entries": [{"index": e["index"], "line_no": e["line_no"], "text": e["text"], "body": e["body"], "action": e["action"],
                                   "seq": e["seq"], "fields": e["fields"]} for e in a["entries"]],
                      "remarks": a["remarks"]} for a in parsed["acls"].values()],
            "objects": [], "object_groups": [], "nameifs": {}, "protocols": ["ip", "tcp", "udp", "icmp"], "port_names": []}


# ----------------------------------------------------------------------------------------------------------------------
# Static reading of a named extended IOS access-list for ONE flow (True / False / None), the later-permit search, and the
# narrow insertion. IOS addresses use wildcard masks; anything not modelled is None and keeps the explicit-deny finding.

import ipaddress as _ip

from app.services.asa_acl import PORT_NAMES, _port_number

IOS_PORT_NAMES = {**PORT_NAMES, "bootps": 67, "bootpc": 68, "isakmp": 500, "non500-isakmp": 4500, "nameserver": 42}


def _port_no(token: str) -> int | None:
    t = str(token).strip().lower()
    return int(t) if t.isdigit() and 0 <= int(t) <= 65535 else IOS_PORT_NAMES.get(t)


def _address_contains(token: str, ip: _ip.IPv4Address) -> tuple[bool | None, str]:
    t = re.sub(r"\s+", " ", token.strip())
    if t == "any":
        return True, "any"
    m = re.fullmatch(r"host (\d+\.\d+\.\d+\.\d+)", t)
    if m:
        try:
            return _ip.IPv4Address(m.group(1)) == ip, t
        except ValueError:
            return None, t
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", t)
    if m:
        try:
            base, wild = int(_ip.IPv4Address(m.group(1))), int(_ip.IPv4Address(m.group(2)))
        except ValueError:
            return None, t
        hit = (int(ip) & ~wild & 0xFFFFFFFF) == (base & ~wild & 0xFFFFFFFF)
        return hit, f"{t} (wildcard)"
    return None, t                                              # object-group, IPv6, …


def _ports_match(spec: str | None, port: int | None) -> bool | None:
    if not spec:
        return True
    if port is None:
        return None
    toks = spec.split()
    if toks[0] in ("eq", "lt", "gt", "neq") and len(toks) == 2:
        n = _port_no(toks[1])
        return None if n is None else {"eq": port == n, "lt": port < n, "gt": port > n, "neq": port != n}[toks[0]]
    if toks[0] == "range" and len(toks) == 3:
        lo, hi = _port_no(toks[1]), _port_no(toks[2])
        return None if lo is None or hi is None else lo <= port <= hi
    return None


def entry_matches(entry: dict, flow: dict) -> tuple[bool | None, list[str]]:
    """(verdict, how) for one extended entry against {src, dst, protocol, port}."""
    f = entry.get("fields")
    if entry.get("kind") != "extended" or f is None:
        return None, ["entry form not modelled"]
    proto = str(flow.get("protocol") or "").lower()
    if f["protocol"] not in ("ip", "tcp", "udp", "icmp"):
        return None, [f"protocol {f['protocol']} not modelled"]
    if f["protocol"] != "ip" and f["protocol"] != proto:
        return False, [f"protocol {f['protocol']} ≠ {proto}"]
    how: list[str] = []
    for side, key in (("source", "src"), ("destination", "dst")):
        try:
            ip = _ip.IPv4Address(str(flow.get(key)))
        except ValueError:
            return None, [f"{side} address of the flow unknown"]
        hit, text = _address_contains(f[side], ip)
        if hit is None:
            return None, [f"{side} {f[side]} not modelled"]
        if not hit:
            return False, [f"{side} {f[side]} does not contain {ip}"]
        how.append(f"{side} {text}" + (f" contains {ip}" if text.endswith("(wildcard)") else ""))
    if f.get("source_port"):
        return None, ["source port conditions not modelled"]
    if f["protocol"] in ("tcp", "udp"):
        pm = _ports_match(f.get("destination_port"), None if flow.get("port") is None else int(flow["port"]))
        if pm is None:
            return None, [f"port {f.get('destination_port')} not modelled"]
        if not pm:
            return False, [f"port {f['destination_port']} ≠ {flow.get('port')}"]
        if f.get("destination_port"):
            how.append(f"destination port {f['destination_port']} matches {flow.get('port')}")
    trailing = [t for t in (f.get("trailing") or "").split() if t not in ("log", "log-input")]
    if trailing:
        return None, [f"condition '{' '.join(trailing)}' not modelled"]   # icmp types, established, time-range, dscp, …
    how.append("protocol " + ("ip (any protocol)" if f["protocol"] == "ip" else f["protocol"]))
    return True, how


def later_permit(text: str, acl_name: str, deciding_index: int, flow: dict) -> dict[str, Any]:
    """Same contract as asa_acl.later_permit, for a named extended IOS list."""
    parsed = parse(text)
    acl = parsed["acls"].get(acl_name)
    if acl is None:
        return {"status": "cross_check_failed", "reason": f"access-list {acl_name} not found"}
    if acl["form"] != "named" or acl["kind"] != "extended":
        return {"status": "not_modelled", "reason": f"access-list {acl_name} is a {acl['kind']} list; only named extended lists are read"}
    entries = {e["index"]: e for e in acl["entries"]}
    verdicts = {i: entry_matches(e, flow) for i, e in entries.items()}
    if deciding_index not in entries:
        return {"status": "cross_check_failed", "reason": f"entry {deciding_index} not in access-list {acl_name}"}
    for i in range(1, deciding_index):
        v, how = verdicts[i]
        if v is None:
            return {"status": "not_modelled", "reason": f"entry {i} ({entries[i]['body']}) cannot be read statically: {how[0]}"}
        if v:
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
        if v:
            if entries[i]["action"] == "permit":
                e = entries[i]
                return {"status": "found", "permit": {"index": e["index"], "line_no": e["line_no"], "body": e["body"], "text": e["text"], "seq": e["seq"]},
                        "between": between, "deciding_how": deciding_how, "permit_how": how}
            between.append({"index": i, "body": entries[i]["body"]})
    return {"status": "none", "reason": "no later entry of the access-list permits this flow", "between": between}


def _address_token(value: str, role: str) -> tuple[str | None, str | None]:
    v = re.sub(r"\s+", " ", (value or "").strip())
    if v == "any":
        return v, None
    m = re.fullmatch(r"host (\d+\.\d+\.\d+\.\d+)", v)
    if m:
        try:
            _ip.IPv4Address(m.group(1))
        except ValueError:
            return None, f"The {role} host address {m.group(1)!r} is not a valid IPv4 address."
        return v, None
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", v)
    if m:
        try:
            _ip.IPv4Address(m.group(1)); _ip.IPv4Address(m.group(2))
        except ValueError:
            return None, f"The {role} {v!r} is not a valid address and wildcard mask."
        return v, None
    return None, f"The {role} {value!r} is not in the supported form: any | host A.B.C.D | A.B.C.D WILDCARD."


def build_entry(spec: dict[str, Any]) -> tuple[str | None, list[str]]:
    """The body of a narrow IOS entry: `{permit|deny} {ip|tcp|udp|icmp} SRC DST [eq PORT]` (no sequence number)."""
    problems: list[str] = []
    action = str(spec.get("action") or "").lower()
    if action not in ("permit", "deny"):
        problems.append("The action must be permit or deny.")
    protocol = str(spec.get("protocol") or "").lower()
    if protocol not in ("ip", "tcp", "udp", "icmp"):
        problems.append("The protocol must be one of ip, tcp, udp, icmp.")
    src, p = _address_token(str(spec.get("source") or ""), "source")
    if p: problems.append(p)
    dst, p = _address_token(str(spec.get("destination") or ""), "destination")
    if p: problems.append(p)
    port_text = ""
    port = spec.get("port")
    if port not in (None, ""):
        if protocol not in ("tcp", "udp"):
            problems.append("A destination port is only valid with tcp or udp.")
        else:
            n = _port_no(str(port))
            if n is None:
                problems.append(f"Port {port!r} must be a number 1–65535 or a known port name.")
            else:
                port_text = f" eq {str(port).strip().lower() if not str(port).strip().isdigit() else n}"
    elif protocol in ("tcp", "udp"):
        problems.append("A narrow tcp/udp entry needs a destination port (the release does not write any-port entries).")
    if src == "any" and dst == "any":
        problems.append("A new entry must be narrow: source and destination cannot both be any.")
    if problems:
        return None, problems
    return f"{action} {protocol} {src} {dst}{port_text}", []


def insert_entry(text: str, acl: str, position: str, anchor_index: int | None, spec: dict[str, Any],
                 anchor_text: str | None = None) -> tuple[str | None, list[str]]:
    """Insert one narrow entry `before`/`after` entry `anchor_index` of a named extended list, or at its `end`.
    Sequence numbers: a list without them gets a plain line (file order is evaluation order); a list with them gets a
    free number between the neighbours; when no whole number is free, or the list mixes numbered and unnumbered
    entries, the position cannot be represented safely and the change is refused with the reason."""
    if not is_ios(text):
        return None, ["This device is not a Cisco IOS router; router access-list edits apply to IOS configurations only."]
    parsed = parse(text)
    a = parsed["acls"].get(acl)
    if a is None:
        return None, [f"Access-list {acl} is not in this configuration. Present: {', '.join(sorted(parsed['acls'])) or 'none'}."]
    if a["form"] != "named" or a["kind"] != "extended":
        return None, [f"Access-list {acl} is a {a['kind']} list; this release inserts into named extended access-lists only."]
    if not a["bindings"]:
        return None, [f"Access-list {acl} is not applied with ip access-group, so an entry in it would decide nothing."]
    body, problems = build_entry(spec)
    if problems:
        return None, problems
    if any(normalise(e["body"]) == normalise(body) for e in a["entries"]):
        return None, [f"Access-list {acl} already contains exactly this entry."]
    entries = a["entries"]
    numbered = [e for e in entries if e["seq"] is not None]
    if numbered and len(numbered) != len(entries):
        return None, [f"Access-list {acl} mixes numbered and unnumbered entries; the position cannot be represented safely. "
                      "Resequence the list (ip access-list resequence) and upload again."]
    lines, nl = _lines(text)
    if position in ("before", "after"):
        if anchor_index is None:
            return None, [f"Choose the entry to insert {position}."]
        anchor = next((e for e in entries if e["index"] == anchor_index), None)
        if anchor is None:
            return None, [f"Access-list {acl} has {len(entries)} entries; there is no entry {anchor_index}."]
        if anchor_text is not None and normalise(anchor_text) not in (normalise(anchor["text"]), normalise(anchor["body"])):
            return None, [f"Entry {anchor_index} of {acl} reads '{anchor['body']}', not '{anchor_text}'. The configuration may have "
                          "changed since the entry was chosen; pick it again."]
        at = anchor["line_no"] - 1 + (1 if position == "after" else 0)
        seq = None
        if numbered:
            prev_e = next((e for e in reversed(entries) if e["index"] < anchor_index), None)
            next_e = next((e for e in entries if e["index"] > anchor_index), None)
            lo, hi = ((prev_e["seq"] if prev_e else 0), anchor["seq"]) if position == "before" else (anchor["seq"], (next_e["seq"] if next_e else anchor["seq"] + 20))
            if hi - lo < 2:
                return None, [f"No free sequence number between {lo} and {hi} in access-list {acl}; the position cannot be represented "
                              "safely. Resequence the list (ip access-list resequence) and upload again."]
            seq = lo + (hi - lo) // 2 if position == "before" or next_e else anchor["seq"] + 10
    elif position == "end":
        at = entries[-1]["line_no"] if entries else a["last_line"]
        seq = (entries[-1]["seq"] + 10) if numbered else None
    else:
        return None, ["The position must be before, after or end."]
    indent = re.match(r"^\s*", lines[entries[0]["line_no"] - 1]).group(0) if entries else " "
    lines.insert(at, f"{indent}{seq} {body}" if seq is not None else f"{indent}{body}")
    return nl.join(lines), []


def _named_extended(parsed: dict[str, Any], acl: str, verb: str) -> tuple[dict | None, list[str]]:
    a = parsed["acls"].get(acl)
    if a is None:
        return None, [f"Access-list {acl} is not in this configuration. Present: {', '.join(sorted(parsed['acls'])) or 'none'}."]
    if a["form"] != "named" or a["kind"] != "extended":
        return None, [f"Access-list {acl} is a {a['kind']} list; this release {verb} named extended access-lists only."]
    return a, []


def _entry_of(a: dict, index: int, expect_text: str | None, acl: str) -> tuple[dict | None, list[str]]:
    e = next((x for x in a["entries"] if x["index"] == index), None)
    if e is None:
        return None, [f"Access-list {acl} has {len(a['entries'])} entries; there is no entry {index}."]
    if expect_text is not None and normalise(expect_text) not in (normalise(e["text"]), normalise(e["body"])):
        return None, [f"Entry {index} of {acl} reads '{e['body']}', not '{expect_text}'. The configuration may have changed since the "
                      "entry was chosen; pick it again."]
    return e, []


def move_entry(text: str, acl: str, index: int, target_index: int, expect_text: str | None = None,
               target_text: str | None = None) -> tuple[str | None, list[str]]:
    """Move a later entry so it sits immediately BEFORE `target_index`, body unchanged. Unnumbered lists: the line moves
    (file order is evaluation order). Numbered lists: the moved entry gets a free sequence number between the target's
    predecessor and the target; when none is free, or the list mixes numbered and unnumbered entries, the move cannot be
    represented safely and is refused with the reason."""
    if not is_ios(text):
        return None, ["This device is not a Cisco IOS router; router access-list edits apply to IOS configurations only."]
    parsed = parse(text)
    a, problems = _named_extended(parsed, acl, "moves entries within")
    if problems:
        return None, problems
    entry, problems = _entry_of(a, index, expect_text, acl)
    if problems:
        return None, problems
    target, problems = _entry_of(a, target_index, target_text, acl)
    if problems:
        return None, problems
    if index == target_index:
        return None, ["Choose two different entries: the one to move and the one it goes above."]
    if index < target_index:
        return None, [f"Entry {index} already comes before entry {target_index}; this release only moves a later entry up."]
    entries = a["entries"]
    numbered = [e for e in entries if e["seq"] is not None]
    if numbered and len(numbered) != len(entries):
        return None, [f"Access-list {acl} mixes numbered and unnumbered entries; the move cannot be represented safely. "
                      "Resequence the list (ip access-list resequence) and upload again."]
    lines, nl = _lines(text)
    raw = lines[entry["line_no"] - 1]
    assert raw.strip() == entry["text"] and lines[target["line_no"] - 1].strip() == target["text"]
    if numbered:
        prev_e = next((e for e in reversed(entries) if e["index"] < target_index), None)
        lo, hi = (prev_e["seq"] if prev_e else 0), target["seq"]
        if hi - lo < 2:
            return None, [f"No free sequence number between {lo} and {hi} in access-list {acl}; the move cannot be represented safely. "
                          "Resequence the list (ip access-list resequence) and upload again."]
        new_seq = lo + (hi - lo) // 2
        indent = re.match(r"^\s*", raw).group(0)
        raw = f"{indent}{new_seq} {entry['body']}"
    lines.pop(entry["line_no"] - 1)
    lines.insert(target["line_no"] - 1, raw)
    return nl.join(lines), []


def set_action(text: str, acl: str, index: int, action: str, expect_text: str | None = None) -> tuple[str | None, list[str]]:
    """Change one entry's permit/deny and nothing else (sequence number and every other field kept)."""
    if not is_ios(text):
        return None, ["This device is not a Cisco IOS router; router access-list edits apply to IOS configurations only."]
    action = str(action or "").lower()
    if action not in ("permit", "deny"):
        return None, ["The action must be permit or deny."]
    parsed = parse(text)
    a, problems = _named_extended(parsed, acl, "changes the action of entries in")
    if problems:
        return None, problems
    entry, problems = _entry_of(a, index, expect_text, acl)
    if problems:
        return None, problems
    if entry["action"] == action:
        return None, [f"Entry {index} of {acl} is already a {action}."]
    lines, nl = _lines(text)
    raw = lines[entry["line_no"] - 1]
    assert raw.strip() == entry["text"]
    new_raw = re.sub(rf"^(\s*(?:\d+\s+)?){entry['action']}\b", rf"\g<1>{action}", raw, count=1)
    if new_raw == raw:
        return None, [f"Entry {index} of {acl} is in a form this release cannot rewrite safely: {entry['text']}"]
    lines[entry["line_no"] - 1] = new_raw
    return nl.join(lines), []


def changed_rule(text: str, acl: str, index: int, action: str) -> str | None:
    new, problems = set_action(text, acl, index, action)
    if problems:
        return None
    return next((e["text"] for e in parse(new)["acls"][acl]["entries"] if e["index"] == index), None)
