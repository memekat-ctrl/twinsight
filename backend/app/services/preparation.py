"""Prepared forwarding-analysis copy: blank the few management settings the forwarding engine rejects.

The uploaded package and every twin-version / candidate folder stay byte-identical; compliance and the Python static
checks keep reading them. Only the copy handed to the forwarding engine differs, and it differs ONLY on lines that:
- sit in a FortiOS file the compliance parser read with zero problems, in the plain export shape (no VDOM wrappers);
- match one of the exact command forms in CATALOGUE (key, argument count, value type and range) — a line the parser
  accepts but whose value is not valid for that command is never eligible; or form a whole block listed in WHOLE_SECTIONS /
  WHOLE_EDITS that holds nothing but listed keys with valid values;
- survive the verification below.
Eligible lines are replaced by EMPTY lines, so every line number the engine reports still points at the uploaded file.

Verification (both must hold, else nothing is prepared for the run and the engine sees the original):
- model check: the prepared text parses with zero problems and equals the original model MINUS the approved
  exclusions (same sections/scopes/order, same edits/order, same remaining settings, values and lines);
- text check: same line count; every line byte-identical except the excluded lines, which are empty.

Engine knowledge used here is recorded with the version of the public FortiOS grammar it was read from and is confirmed
by the live probes in tests/test_preparation_batfish_live.py; nothing in this module tolerates engine warnings, removes
unfamiliar sections or touches an `end` line on its own.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services.compliance.fortios import Config, Setting, is_fortios, parse

PREPARATION_VERSION = 3

# Exact command forms whose lines may be blanked. Values are validated, never just tokenised.
INT = re.compile(r"^\d+$")
ALLOWACCESS_TOKENS = frozenset({"ping", "https", "ssh", "snmp", "http", "telnet", "fgfm", "radius-acct", "probe-response",
                                "fabric", "ftm", "speed-test",     # FortiOS 7.2 option set
                                "capwap"})                         # FortiOS 6.0 option set adds capwap (6.0 CLI reference, system interface)


def _int_in(low: int, high: int):
    def check(values: list[str]) -> bool:
        return len(values) == 1 and bool(INT.match(values[0])) and low <= int(values[0]) <= high
    return check


def _enable_disable(values: list[str]) -> bool:
    return len(values) == 1 and values[0] in ("enable", "disable")


def _one_of(*options: str):
    def check(values: list[str]) -> bool:
        return len(values) == 1 and values[0] in options
    return check


def _allowaccess(values: list[str]) -> bool:
    return len(values) >= 1 and all(v in ALLOWACCESS_TOKENS for v in values) and len(set(values)) == len(values)


# (section path, has edits?) -> key -> (validator for `set`, unset allowed?)
CATALOGUE: dict[str, dict[str, tuple[Any, bool]]] = {
    "system global": {
        "admintimeout": (_int_in(1, 480), False),
        "admin-lockout-threshold": (_int_in(1, 10), False),
        "admin-lockout-duration": (_int_in(1, 2147483647), False),
        "strong-crypto": (_enable_disable, False),
    },
    "system interface": {
        "allowaccess": (_allowaccess, True),
        # Preparation version 3 (physical-lab exports). Each form was checked against the public FortiOS grammar
        # (Fortios_interface.g4, master, read 30 Nov 2026: alias, description, interface, ip, member, mtu, mtu-override,
        # secondary-ip, speed, status, type, vdom, vlanid, vrf and snmp-index are read; role and mode are not) and
        # against the FortiOS 6.0 CLI reference for the option values. Live confirmation: tests/test_preparation_batfish_live.py.
        "role": (_one_of("lan", "wan", "dmz", "undefined"), False),     # GUI role label only; no forwarding meaning
        # `mode static` only: it names the default, so blanking it changes nothing the engine would read. `mode dhcp` and
        # `mode pppoe` decide how the interface gets connectivity; no verified model handles dynamic addressing, so they
        # stay in the copy and the gate reports them (review of 30 Nov: never hide dynamic addressing behind a static-looking entry).
        "mode": (_one_of("static"), False),
    },
    "firewall policy": {
        # Fortios_policy.g4 reads action, comments, name, status, uuid, srcaddr/dstaddr, srcintf/dstintf, service.
        "fsso": (_one_of("disable"), False),                            # ONLY `disable`: an enabled FSSO policy is identity-based
        "logtraffic": (_one_of("all", "utm", "disable"), False),        # logging choice; never changes what a policy matches or does
    },
}
# A whole `edit` block that may be blanked: a FortiOS hardware-switch interface that the file shows to be INERT. Its type is
# not in the public grammar (interface_type: aggregate, emac-vlan, loopback, physical, redundant, tunnel, vlan, wl-mesh);
# left in, the engine defaults the entry to a VLAN type, warns "Interface edit block ignored: interface must be set" and
# the gate blocks. Having no address is NOT enough (review of 30 Nov): a hardware switch can carry switched traffic and be
# named by policies, zones, routes, DHCP servers or VLAN sub-interfaces. The entry is excluded ONLY when, in this file and
# this package, it (a) holds nothing but the keys below with valid values and no ip/member/vlanid/interface/nested table,
# (b) is not named as a value anywhere else in the file (policies' srcintf/dstintf, zones, routes, `set interface`, …),
# (c) has no member ports defined (`system virtual-switch` / `system switch-interface` entry of the same name) and
# (d) is not an endpoint of any cable in the package's layer-1 topology. Otherwise it stays and blocks the gate honestly.
WHOLE_EDITS: dict[str, dict[str, Any]] = {
    "system interface": {
        "when": {"type": "hard-switch"},
        "allowed": {"vdom": lambda v: len(v) == 1, "type": _one_of("hard-switch"), "allowaccess": _allowaccess,
                    "stp": _enable_disable, "role": _one_of("lan", "wan", "dmz", "undefined"),
                    "snmp-index": _int_in(0, 2147483647), "status": _one_of("up", "down"),
                    "description": lambda v: True, "alias": lambda v: True},
        "membership_sections": ("system virtual-switch", "system switch-interface", "system physical-switch"),
        "note": "hardware-switch interface that this file shows to be inert: no address, no member ports defined, not named by "
                "any policy, zone, route or other setting, not cabled; the forwarding engine cannot read a hard-switch entry, "
                "so the whole entry is excluded from the copy",
    },
}
# A whole section that may be blanked when it holds nothing but these keys (each at most once, valid values).
def _filename(values: list[str]) -> bool:
    return len(values) == 1 and bool(re.match(r"^[A-Za-z0-9._-]{1,255}$", values[0]))


WHOLE_SECTIONS: dict[str, dict[str, Any]] = {
    # `show full-configuration system auto-install` also prints the two file names (FortiOS 6.0 CLI reference:
    # default-config-file / default-image-file <filename_str>); still USB auto-install at boot only (version 3).
    "system auto-install": {"auto-install-config": _enable_disable, "auto-install-image": _enable_disable,
                            "default-config-file": _filename, "default-image-file": _filename},
    # FortiOS password policy (version 2). Eligibility follows the documented FortiOS 6.0 CLI syntax, ranges and option
    # values (docs.fortinet.com FortiOS 6.0 CLI reference, "system password-policy"), NOT the benchmark's recommended
    # values: a configuration with stronger or weaker settings must still be analysable, and compliance — which reads the
    # unprepared file — decides whether the values meet the benchmark. Any key or value outside this list stays in the
    # copy, so the engine reports it and the unchanged gate decides.
    "system password-policy": {
        "status": _enable_disable,
        "apply-to": lambda v: bool(v) and len(v) == len(set(v)) and set(v) <= {"admin-password", "ipsec-preshared-key"},
        "minimum-length": _int_in(8, 128),
        "min-lower-case-letter": _int_in(0, 128),
        "min-upper-case-letter": _int_in(0, 128),
        "min-non-alphanumeric": _int_in(0, 128),
        "min-number": _int_in(0, 128),
        "change-4-characters": _enable_disable,
        "expire-status": _enable_disable,
        "expire-day": _int_in(1, 999),
        "reuse-password": _enable_disable,
    },
}
NOTES = {
    "admintimeout": "administrative idle timeout; not part of the forwarding model",
    "admin-lockout-threshold": "administrator lockout; not part of the forwarding model",
    "admin-lockout-duration": "administrator lockout; not part of the forwarding model",
    "strong-crypto": "cipher policy for management, TLS and VPN; cryptographic behaviour is not modelled or verified "
                     "in either copy — excluded for forwarding analysis only",
    "allowaccess": "administrative access services on an interface; management-service reachability is never inferred "
                   "from the model",
    "role": "interface role label used by the GUI; no forwarding meaning",
    "mode": "`mode static` names the default addressing mode; blanking it changes nothing the engine reads (dynamic modes are never blanked)",
    "fsso": "FSSO disabled on the policy: no identity condition to lose; the policy's match and action are unchanged",
    "logtraffic": "traffic logging choice; never changes what a policy matches or does",
    "system auto-install": "USB auto-install at boot; not part of the forwarding model",
    "system password-policy": "password rules retained for compliance; authentication and existing password strength are not modelled by forwarding analysis",
}

# Config blocks the engine's lexer discards without any warning (public FortiOS grammar, master, read 23 Nov 2026;
# confirmation per family by the live probes). Present-but-ignored blocks are REPORTED, never prepared.
ENGINE_IGNORE_LIST_VERSION = "fortios-grammar-master-2026-11-23"
ENGINE_IGNORED_SECTIONS = frozenset({
    "system accprofile", "system admin", "system api-user", "system automation-action", "system automation-stitch",
    "system automation-trigger", "system custom-language", "system email-server", "system np6", "system replacemsg-image",
    "system session-helper", "system sso-admin", "system storage",
    "firewall address6", "firewall multicast-address", "firewall service category", "firewall wildcard-fqdn",
    "switch-controller", "wanopt",
})


@dataclass
class FilePreparation:
    file: str
    fortios: bool
    prepared: bool = False
    reason: str | None = None                 # why nothing was prepared for this file
    excluded: list[dict] = field(default_factory=list)   # {line, text, section, scope, key, note}
    ignored_sections: list[dict] = field(default_factory=list)   # {section, line}: present, discarded by the engine
    original_sha256: str | None = None
    prepared_sha256: str | None = None


# ---------------------------------------------------------------- eligibility
def _setting_eligible(section: str, setting: Setting) -> bool:
    entry = CATALOGUE.get(section, {}).get(setting.key)
    if entry is None or setting.partial or len(setting.lines) != 1:
        return False
    validator, unset_ok = entry
    if setting.unset:
        return unset_ok and setting.values == []
    return bool(validator(setting.values))


def _whole_section_eligible(section_path: str, body, has_edits: bool) -> bool:
    allowed = WHOLE_SECTIONS.get(section_path)
    if allowed is None or has_edits or body is None or not body.settings or body.repeated or body.children:
        return False
    for key, setting in body.settings.items():
        validator = allowed.get(key)
        if validator is None or setting.unset or setting.partial or len(setting.lines) != 1 or not validator(setting.values):
            return False
    return True


def _referenced_elsewhere(config: Config, section_path: str, name: str) -> bool:
    """True when `name` appears as a value of ANY setting outside its own entry (policies, zones, routes, sub-interfaces,
    DHCP servers, addresses …) or names an entry of a membership section. Nested tables are searched too."""
    def in_block(block, own: bool) -> bool:
        if block is None:
            return False
        if not own and any(name in s.values for s in block.settings.values()):
            return True
        return any(in_section(child, False) for child in block.children)

    def in_section(section, _own_section: bool) -> bool:
        if in_block(section.body, False):
            return True
        return any(in_block(section.edits[n], section.path == section_path and n == name) for n in section.edit_order)

    return any(in_section(s, s.path == section_path) for s in config.sections)


def _whole_edit_eligible(section_path: str, name: str, block, config: Config, cabled: frozenset[str]) -> bool:
    rule = WHOLE_EDITS.get(section_path)
    if rule is None or block is None or block.end_line is None or block.repeated or block.children or not block.settings:
        return False
    for key, value in rule["when"].items():
        setting = block.settings.get(key)
        if setting is None or setting.unset or setting.partial or setting.values != [value]:
            return False
    for key, setting in block.settings.items():
        validator = rule["allowed"].get(key)
        if validator is None or setting.unset or setting.partial or len(setting.lines) != 1 or not validator(setting.values):
            return False
    if name in cabled:                                                         # (d) a cable ends on it
        return False
    for path in rule.get("membership_sections", ()):                           # (c) member ports are defined for it
        for section in config.find(path, any_scope=True):
            if name in section.edits:
                return False
    if _referenced_elsewhere(config, section_path, name):                      # (b) something else names it
        return False
    return True


def plan_exclusions(config: Config, cabled: frozenset[str] | set[str] | None = None) -> list[dict]:
    """Lines eligible for blanking in ONE parsed FortiOS file (plain export shape only, zero parser problems).
    `cabled`: the interface names of THIS device that end a cable in the package's layer-1 topology. None means the
    cabling evidence could not be established (no readable topology, or no hostname to look the device up by): then no
    whole-entry rule applies at all — an entry is never excluded on the assumption that nothing is cabled to it."""
    if config.problems or any(s.scope is not None for s in config.sections):
        return []
    out: list[dict] = []
    for section in config.sections:
        if section.path in WHOLE_SECTIONS:
            if _whole_section_eligible(section.path, section.body, bool(section.edits)) and section.end_line is not None:
                out.append({"line": section.line, "kind": "section", "section": section.path, "scope": None,
                            "key": None, "note": NOTES[section.path],
                            "lines": list(range(section.line, section.end_line + 1))})
            continue
        if section.path not in CATALOGUE and section.path not in WHOLE_EDITS:
            continue
        blocks = [("", section.body)] if section.body and not section.edits else []
        blocks += [(name, section.edits[name]) for name in section.edit_order]
        for name, block in blocks:
            if block is None:
                continue
            if name and cabled is not None and _whole_edit_eligible(section.path, name, block, config, frozenset(cabled)):
                out.append({"line": block.line, "kind": "edit", "section": section.path, "scope": None, "edit": name,
                            "key": None, "note": WHOLE_EDITS[section.path]["note"],
                            "lines": list(range(block.line, block.end_line + 1))})
                continue
            if section.path not in CATALOGUE:
                continue
            for key, setting in block.settings.items():
                if key in block.repeated:          # the same key twice in one block is ambiguous: leave both
                    continue
                if _setting_eligible(section.path, setting):
                    out.append({"line": setting.line, "kind": "setting", "section": section.path, "scope": None,
                                "edit": name or None, "key": key, "note": NOTES[key], "lines": [setting.line]})
    return out


# ---------------------------------------------------------------- verification
def _model(config: Config, drop: set[int], drop_sections: set[int], drop_edits: set[int] = frozenset()) -> list:
    """A comparable shape of the configuration: sections, edits and settings, minus lines in `drop`."""
    out = []
    for s in config.sections:
        if s.line in drop_sections:
            continue
        def block_shape(b):
            return None if b is None else [(k, v.values, v.unset, v.lines) for k, v in b.settings.items() if v.line not in drop]
        out.append((s.path, s.scope, block_shape(s.body),
                    [(n, block_shape(s.edits[n])) for n in s.edit_order if s.edits[n].line not in drop_edits]))
    return out


def blank_lines(text: str, lines: set[int]) -> str:
    newline = "\r\n" if "\r\n" in text else "\n"
    rows = text.split(newline)
    for n in lines:
        rows[n - 1] = ""
    return newline.join(rows)


# FLOW: Proof that the copy sent to the engine differs from the upload only by blanked, pre-approved management
# lines: compared line by line, then re-parsed. On any discrepancy the engine gets the original file instead.
def verify(original: str, prepared: str, excluded: list[dict]) -> str | None:
    """None when the prepared text is the original minus exactly the approved exclusions; else the first discrepancy."""
    drop = {n for e in excluded for n in e["lines"]}
    drop_sections = {e["line"] for e in excluded if e["kind"] == "section"}
    drop_edits = {e["line"] for e in excluded if e["kind"] == "edit"}
    o_rows, p_rows = original.splitlines(), prepared.splitlines()
    if len(o_rows) != len(p_rows):
        return "line count changed"
    for i, (a, b) in enumerate(zip(o_rows, p_rows), start=1):
        if i in drop:
            if b != "":
                return f"line {i} should be empty"
        elif a != b:
            return f"line {i} changed"
    before, after = parse(original), parse(prepared)
    if after.problems:
        return f"prepared text has parser problems: {after.problems[0]['problem']} at line {after.problems[0]['line']}"
    if _model(before, drop, drop_sections, drop_edits) != _model(after, set(), set()):
        return "prepared structure differs from the original minus the approved exclusions"
    return None


# ---------------------------------------------------------------- per file / per network folder
def prepare_text(text: str, cabled: frozenset[str] | set[str] | None = None) -> tuple[str, list[dict], list[dict], str | None]:
    """(prepared text, exclusions, ignored sections present, reason when untouched). `cabled` as in plan_exclusions:
    None (the default) disables whole-entry exclusion; prepare_network supplies the real cabling per device."""
    config = parse(text)
    ignored = [{"section": s.path, "line": s.line} for s in config.sections if s.path in ENGINE_IGNORED_SECTIONS]
    if config.problems:
        return text, [], ignored, f"configuration text not read reliably ({config.problems[0]['problem']} at line {config.problems[0]['line']})"
    if any(s.scope is not None for s in config.sections):
        return text, [], ignored, "VDOM-mode export: preparation is limited to the plain export shape"
    excluded = plan_exclusions(config, cabled)
    if not excluded:
        return text, [], ignored, None
    prepared = blank_lines(text, {n for e in excluded for n in e["lines"]})
    problem = verify(text, prepared, excluded)
    if problem:
        return text, [], ignored, f"verification failed: {problem}"
    return prepared, excluded, ignored, None


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_hash(folder: Path) -> str:
    """SHA-256 over every file path and content (same recipe as analysis.tree_hash)."""
    digest = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        digest.update(path.relative_to(folder).as_posix().encode())
        digest.update(b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def cabled_interfaces(network_dir: Path) -> dict[str, frozenset[str]] | None:
    """{hostname (lower): interface names that end a cable} from the package's layer-1 topology. None when the topology
    is absent or unreadable, or when any cable end is malformed: the cabling is then NOT established."""
    path = network_dir / "batfish" / "layer1_topology.json"
    out: dict[str, set[str]] = {}
    try:
        edges = json.loads(path.read_text(encoding="utf-8")).get("edges")
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(edges, list):
        return None
    for edge in edges:
        for end in ("node1", "node2"):
            node = edge.get(end) if isinstance(edge, dict) else None
            if not (isinstance(node, dict) and node.get("hostname") and node.get("interfaceName")):
                return None
            out.setdefault(str(node["hostname"]).strip().lower(), set()).add(str(node["interfaceName"]))
    return {k: frozenset(v) for k, v in out.items()}


def configured_hostname(config: Config) -> str | None:
    """The device's hostname as the parser read it (quoted or not), from exactly one `system global` block; else None."""
    sections = config.find("system global", any_scope=True)
    if len(sections) != 1 or sections[0].body is None:
        return None
    setting = sections[0].body.settings.get("hostname")
    if setting is None or setting.unset or setting.partial or len(setting.values) != 1 or not setting.values[0].strip():
        return None
    return setting.values[0].strip()


def prepare_network(network_dir: Path, target_dir: Path) -> dict[str, Any]:
    """Prepare every FortiOS configuration under network_dir/configs. Writes a full copy of the network folder to
    target_dir ONLY when at least one line was excluded; otherwise nothing is written. Returns the record."""
    network_dir, target_dir = network_dir.resolve(), target_dir.resolve()
    if target_dir == network_dir or network_dir in target_dir.parents or target_dir in network_dir.parents:
        raise ValueError("Preparation target must be a separate folder from its source.")
    files: list[FilePreparation] = []
    outputs: dict[Path, str] = {}
    cables = cabled_interfaces(network_dir)
    for path in sorted((network_dir / "configs").glob("*")):
        if not path.is_file():
            continue
        raw = path.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        entry = FilePreparation(file=path.name, fortios=is_fortios(text), original_sha256=_sha(raw))
        if entry.fortios:
            # Cabling evidence for THIS device: the hostname the parser read (quoted or bare) looked up in the topology.
            # No readable topology or no hostname -> None -> whole-entry exclusion is disabled for the file.
            host = configured_hostname(parse(text))
            cabled = cables.get(host.lower(), frozenset()) if (cables is not None and host) else None
            prepared, excluded, ignored, reason = prepare_text(text, cabled)
            entry.ignored_sections, entry.reason = ignored, reason
            if excluded:
                entry.prepared, entry.excluded = True, excluded
                outputs[path] = prepared
        files.append(entry)
    record: dict[str, Any] = {"version": PREPARATION_VERSION, "engine_ignore_list": ENGINE_IGNORE_LIST_VERSION,
                              "applied": bool(outputs), "path": None, "prepared_hash": None,
                              "files": [], "excluded_lines": sum(len(e.excluded) for e in files)}
    if outputs:
        if target_dir.exists():
            raise FileExistsError(f"Preparation target already exists: {target_dir}")
        shutil.copytree(network_dir, target_dir)
        for path, prepared in outputs.items():
            out = target_dir / path.relative_to(network_dir)
            out.write_text(prepared, encoding="utf-8", newline="")
            for entry in files:
                if entry.file == path.name:
                    entry.prepared_sha256 = _sha(out.read_bytes())
    record["files"] = [vars(f) for f in files]
    if outputs:
        record["prepared_hash"] = tree_hash(target_dir)
        record["path"] = str(target_dir)
        (target_dir.parent / "PREPARATION.json").write_text(json.dumps(record, indent=2, default=str) + "\n", encoding="utf-8")
    return record
