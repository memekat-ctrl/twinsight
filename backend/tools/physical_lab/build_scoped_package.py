"""Build a TwinSight upload package whose FortiOS configuration files are SCOPED LAB CONFIGURATIONS reconstructed from
recorded sources, with full provenance, and with every secret removed from the distributable files.

This is a repair tool for the physical-lab packages (FortiGate-61E, FortiOS 6.0.3, two firewalls, one switch, two
endpoint stand-ins). It makes no claim about arbitrary FortiGate exports: every section family that appears in the
sources must be mapped below (retained, or omitted with a stated reason and a programmatic check); an unmapped family,
a forwarding-relevant feature that is actually configured, a policy that uses a feature outside the verified scope, or a
value conflict between two sources STOPS the build instead of being resolved silently.

One authoritative configuration per device. The file written to network/configs/<device>.cfg is the only configuration
TwinSight keeps for the device in that twin version: compliance reads it, the forwarding engine receives the prepared
copy that services/preparation.py derives from it at analysis time, candidates/Apply/rollback copy it with the version.
Nothing else in the package is a configuration of the device; the unredacted originals never enter the package.

Sources per device:
- export   — the device's own `show` export (`.conf`). Required.
- capture  — optional console capture holding `show full-configuration system global`, `show full-configuration system
             auto-install`, `show system password-policy`, `show system interface`, `show firewall policy`. The capture is
             joined to the export only after the overlap check: every table both sources print must agree value for value
             (system global: the capture must contain every exported key with the same value). A disagreement is a material
             conflict and stops the build. The join is documented as a reconstruction of two separately collected outputs,
             never as one simultaneous export.

What is retained (the declared lab scope):
- header lines; `system global`: the forwarding-modelled hostname plus the administrative settings the selected CIS
  controls assess (listed in the spec), each from the first source that states it explicitly;
- `system interface`: every entry, every line, EXCEPT entries with DHCP/PPPoE addressing and hardware-switch entries,
  which are left out with a recorded reason after checking they are not cabled, not lab interfaces and not referenced by
  any retained setting (a relevant one stops the build); `system password-policy`; `system auto-install` (capture);
- `system admin`: every entry, with secret values replaced by REDACTED_SECRET and each redaction recorded;
- `firewall address` / `addrgrp` / `service custom` / `service group`: the objects the retained policies reference
  (transitively through groups); `firewall policy`: every entry, every line; `router static`: whole.
Everything else is omitted and recorded by source line range with a hash and a reason; routing-protocol blocks are omitted
only when they hold no `set` line at all; the schedule `always` only after checking it covers all seven days.

Usage (from backend/, with the venv active):
    python -m tools.physical_lab.build_scoped_package --spec tools/physical_lab/specs/hardened_05.json
        --sources <folder holding the extracted source packages> --out <output folder> [--snapshot-at ISO-8601]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services import package_provenance, preparation
from app.services.compliance.catalog import profiles as catalogue_profiles
from app.services.compliance.fortios import Block, Config, Section, parse
from app.services.compliance.runner import assess_device
from app.services.package_check import check_package

MARKER = package_provenance.REDACTION_MARKER
LABEL = ("Scoped lab configuration reconstructed from recorded sources (FortiGate show export plus console captures). "
         "Not a complete FortiGate export and not a device restore file.")


class BuildError(SystemExit):
    def __init__(self, message: str) -> None:
        super().__init__(f"BUILD STOPPED: {message}")


# ------------------------------------------------------------------ section families -> omission reasons
# Every top-level section of the sources must match exactly one entry (first match wins); unmapped -> BuildError.
# ("regex on the section path", reason_code, assessment). RETAIN marks families handled by the retention logic.
RETAIN = "__retain__"
FAMILIES: list[tuple[str, str, str]] = [
    (r"^system global$", RETAIN, ""),
    (r"^system interface$", RETAIN, ""),
    (r"^system password-policy$", RETAIN, ""),
    (r"^system auto-install$", RETAIN, ""),
    (r"^system admin$", RETAIN, ""),
    (r"^firewall (address|addrgrp|service custom|service group)$", RETAIN, ""),
    (r"^firewall policy$", RETAIN, ""),
    (r"^router static$", RETAIN, ""),
    (r"^router (rip|ripng|ospf|ospf6|bgp|isis|multicast)$", "routing_process_unconfigured",
     "routing-protocol block holds no `set` line (only empty redistribute stubs or nothing): no routing process is "
     "configured, so it contributes no route; checked line by line"),
    (r"^system (physical-switch|virtual-switch)$", "hardware_switch",
     "hardware-switch definition (member ports internal2-7): no member port is cabled in the lab topology and the switch "
     "interface carries no address; outside the declared Ethernet lab scope"),
    (r"^(vpn certificate (ca|local)|firewall ssh (local-key|local-ca))$", "secret_material",
     "certificate / key material: contains private keys and encrypted passwords; omitted from the distributable package "
     "and never needed by the selected controls or the forwarding model"),
    (r"^vpn ssl ", "vpn_unreferenced",
     "SSL-VPN settings and portals: no firewall policy references ssl.root and no VPN tunnel is configured, so no lab flow "
     "can traverse a VPN; outside the declared lab scope"),
    (r"^firewall schedule recurring$", "schedule_always",
     "the only schedule the retained policies use is `always`, checked to cover all seven days; the engine does not model "
     "schedules and already reports the policy's schedule line as the single tolerated warning"),
    (r"^(webfilter|ips|antivirus|spamfilter|dlp|application|dnsfilter|voip|icap|waf|firewall profile-protocol-options|"
     r"firewall ssl-ssh-profile|firewall shaper|web-proxy|wanopt|endpoint-control)\b", "utm_profile_unreferenced",
     "security-profile / inspection / shaping object: no retained policy references any profile, sensor, shaper or "
     "inspection option (checked key by key), so it never acts on a lab flow"),
    (r"^(user |system (snmp|central-management|cluster-sync|fortiguard|email-server|ntp|dns|ha|settings|object-tagging|"
     r"session-helper|storage|accprofile|custom-language|replacemsg)|log |report |firewall ssh setting|"
     r"switch-controller|wireless-controller)", "management_plane",
     "device-management, logging, authentication-server or wireless/switch-controller setting: not assessed by the "
     "selected controls and not part of the forwarding model for the lab flows (HA holds only `override disable`: no "
     "HA group is configured)"),
    (r"^firewall (multicast-address|address6|multicast-address6|wildcard-fqdn custom|service category)$", "not_referenced_object",
     "address/service table not referenced by any retained policy"),
]
# Section families that DO shape forwarding when present with content. Any of these with a `set`/`edit` line stops the
# build: someone has to decide whether it belongs in the lab scope before a package is produced.
FORWARDING_FAMILIES = re.compile(
    r"^(vpn ipsec|system zone|system virtual-wire-pair|firewall (vip|vip46|vip64|vipgrp|ippool|central-snat-map|policy6|"
    r"local-in-policy|DoS-policy|interface-policy|shaping-policy|proxy-policy|multicast-policy|sniffer|ttl-policy)|"
    r"system (sdwan|virtual-wan-link|dhcp server|link-monitor|gre-tunnel|ipip-tunnel|vxlan|ipsec-aggregate|pppoe-interface)|"
    r"router (policy|static6|prefix-list|route-map|access-list|aspath-list|community-list|key-chain))")
# Keys a retained policy may use. Anything else (profiles, NAT, users, groups, shaping …) is outside the verified scope.
POLICY_KEYS = {"name", "uuid", "srcintf", "dstintf", "srcaddr", "dstaddr", "action", "schedule", "service", "fsso",
               "logtraffic", "status", "comments"}
# Keys whose values are secrets wherever they appear in a retained section.
SECRET_KEYS = re.compile(r"(^|-)(password|passwd|psksecret|secret|private-key|key)$")
SECRET_SCAN = [re.compile(p) for p in (r"\bENC\s+[A-Za-z0-9+/=]{8,}", r"BEGIN [A-Z ]*PRIVATE KEY", r"\bsecret \d \$", r"\bpassword 7 \S",
                                       r"\$[189]\$", r"psksecret", r"community \S+ R[OW]")]
CISCO_SECRET_LINES = re.compile(r"^(\s*)((?:enable )?(?:secret|password) \d |username \S+(?: privilege \d+)? (?:secret|password) \d |"
                                r"snmp-server community |key-string |.*\bpassword 7 )(\S+)(.*)$")


# ------------------------------------------------------------------ helpers
@dataclass
class Line:
    text: str
    source: str          # source id ("export" | "capture")
    source_line: int     # 1-based line in that source file


@dataclass
class SourceText:
    id: str
    file: str            # path relative to --sources (for the record)
    raw: str
    sha256: str
    kind: str
    lines: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.lines = self.raw.split("\n")


@dataclass
class Omission:
    source: str
    first_line: int
    last_line: int
    section: str
    reason_code: str
    assessment: str                 # recorded once per reason code in transformations.json ("reason_codes")
    sha256_normalized_text: str
    edit: str | None = None
    key: str | None = None
    contains_secrets: bool = False

    def as_record(self) -> dict[str, Any]:
        out: dict[str, Any] = {"source": self.source, "first_line": self.first_line, "last_line": self.last_line,
                               "section": self.section, "reason_code": self.reason_code, "sha256_normalized_text": self.sha256_normalized_text}
        if self.edit is not None:
            out["edit"] = self.edit
        if self.key is not None:
            out["key"] = self.key
        if self.contains_secrets:
            out["contains_secrets"] = True
        return out


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalized(lines: list[str]) -> str:
    return "\n".join(l.rstrip() for l in lines)


def read_source(root: Path, rel: str, sid: str, kind: str) -> SourceText:
    path = root / rel
    if not path.is_file():
        raise BuildError(f"source file not found: {path}")
    raw = path.read_bytes()
    return SourceText(sid, rel, raw.decode("utf-8", errors="strict").replace("\r\n", "\n"), hashlib.sha256(raw).hexdigest(), kind)


def section_text(src: SourceText, section: Section) -> list[str]:
    return src.lines[section.line - 1: section.end_line]


def family_of(path: str) -> tuple[str, str]:
    for pattern, code, assessment in FAMILIES:
        if re.search(pattern, path):
            return code, assessment
    raise BuildError(f"section family not mapped: `config {path}` — decide whether it belongs in the lab scope and add it "
                     f"to FAMILIES before building")


def block_has_statements(src: SourceText, section: Section) -> bool:
    return any(re.match(r"^\s*(set|unset|append|edit)\b", l) for l in section_text(src, section)[1:-1])


# ------------------------------------------------------------------ capture parsing
PROMPT = re.compile(r"^(?P<host>\S+) # ?(?P<command>.*)$")


def capture_commands(src: SourceText) -> dict[str, tuple[int, list[str]]]:
    """{command: (1-based line of the first output line, output lines)} for every `host # command` prompt line.
    Only `show …` outputs are used; other commands (get …, failed commands) are parsed only if asked for."""
    out: dict[str, tuple[int, list[str]]] = {}
    current: str | None = None
    start = 0
    body: list[str] = []
    for n, line in enumerate(src.lines, start=1):
        m = PROMPT.match(line.rstrip())
        if m:
            if current is not None:
                out[current] = (start, body)
            current, start, body = m["command"].strip(), n + 1, []
            continue
        if current is not None:
            body.append(line)
    if current is not None:
        out[current] = (start, body)
    return out


def parse_at(lines: list[str], offset: int) -> tuple[Config, int]:
    """Parse command output; section/setting line numbers are relative to the output, `offset` maps them to the file."""
    cfg = parse("\n".join(lines))
    if cfg.problems:
        p = cfg.problems[0]
        raise BuildError(f"capture output not readable: {p['problem']} at capture line {offset + p['line'] - 1}: {p['text']}")
    return cfg, offset - 1


def blocks_of(section: Section) -> list[tuple[str | None, Block]]:
    out: list[tuple[str | None, Block]] = [(None, section.body)] if section.body and not section.edits else []
    out += [(n, section.edits[n]) for n in section.edit_order]
    return out


def compare_blocks(what: str, a: Block | None, b: Block | None, keys: set[str] | None = None) -> list[str]:
    """Keys present in both blocks must have the same values; `keys` restricts the comparison."""
    problems: list[str] = []
    if a is None or b is None:
        return problems
    for key in sorted(set(a.settings) & set(b.settings)):
        if keys is not None and key not in keys:
            continue
        va, vb = a.settings[key], b.settings[key]
        if va.values != vb.values or va.unset != vb.unset:
            problems.append(f"{what}: `{key}` is {va.values or 'unset'} in one source and {vb.values or 'unset'} in the other")
    return problems


# ------------------------------------------------------------------ the per-device reconstruction
class DeviceBuild:
    def __init__(self, spec: dict, device: dict, sources_root: Path, retention: dict, cabled: frozenset[str] = frozenset()) -> None:
        self.spec, self.device, self.retention, self.cabled = spec, device, retention, cabled
        self.asset_id = device["asset_id"]
        self.export = read_source(sources_root, device["export"], "export", "FortiOS `show` configuration export")
        self.capture = (read_source(sources_root, device["capture"], "capture", "console capture: show full-configuration / show")
                        if device.get("capture") else None)
        # The raw export may hold multi-line quoted certificate blocks the plain parser cannot place; those sit in sections
        # that are omitted whole. Every retained line is re-parsed in build(), where any problem is fatal.
        self.config = parse(self.export.raw)
        if self.config.header is None:
            raise BuildError(f"{self.asset_id}: export has no #config-version header")
        self.out: list[Line] = []
        self.omitted: list[Omission] = []
        self.redactions: list[dict] = []
        self.retained_sections: list[dict] = []
        self.conflicts_checked: list[dict] = []
        self.notes: list[str] = []
        self.capture_cmds = capture_commands(self.capture) if self.capture else {}

    # ---- emit helpers
    def emit(self, text: str, source: str, source_line: int) -> None:
        self.out.append(Line(text, source, source_line))

    def emit_range(self, src: SourceText, first: int, last: int) -> None:
        for n in range(first, last + 1):
            self.emit(src.lines[n - 1], src.id, n)

    def omit(self, src: SourceText, first: int, last: int, section: str, code: str, assessment: str, edit: str | None = None,
             secrets: bool = False, key: str | None = None) -> None:
        text = normalized(src.lines[first - 1: last])
        self.omitted.append(Omission(src.id, first, last, section, code, assessment, sha256_text(text), edit, key, secrets))

    def section_of_capture(self, command: str, path: str) -> tuple[Section, int] | None:
        if command not in self.capture_cmds:
            return None
        start, body = self.capture_cmds[command]
        cfg, offset = parse_at(body, start)
        found = [s for s in cfg.sections if s.path == path]
        if len(found) != 1:
            raise BuildError(f"{self.asset_id}: capture `{command}` does not hold exactly one `config {path}` block")
        return found[0], offset

    def only_section(self, path: str) -> Section | None:
        found = self.config.find(path)
        if len(found) > 1:
            raise BuildError(f"{self.asset_id}: `config {path}` appears {len(found)} times in the export")
        return found[0] if found else None

    # ---- system global
    def build_global(self) -> None:
        sec = self.only_section("system global")
        if sec is None or sec.body is None:
            raise BuildError(f"{self.asset_id}: export has no `config system global`")
        keep = list(self.retention["system_global_keys"])
        cap = self.section_of_capture("show full-configuration system global", "system global")
        chosen: dict[str, Line] = {}
        for key, setting in sec.body.settings.items():
            if key in keep:
                chosen[key] = Line(self.export.lines[setting.line - 1], "export", setting.line)
            else:
                self.omit(self.export, setting.line, setting.line, "system global", "global_setting_not_retained",
                          "exported system-global setting outside the declared lab scope: not read by the forwarding model, "
                          "no verified preparation rule, not assessed by the selected controls", key=key)
        order = list(sec.body.settings)
        if cap is not None:
            csec, offset = cap
            problems = compare_blocks("system global (export vs full-configuration capture)", sec.body, csec.body)
            missing = [k for k in sec.body.settings if k not in csec.body.settings]
            if missing:
                problems.append(f"system global: exported keys {missing} are absent from the full-configuration capture")
            if problems:
                raise BuildError(f"{self.asset_id}: material conflict between sources — " + "; ".join(problems))
            self.conflicts_checked.append({"section": "system global", "method": "every exported key must appear in the capture "
                                           "with the same value", "keys_compared": sorted(set(sec.body.settings) & set(csec.body.settings)),
                                           "result": "no conflict"})
            order = list(csec.body.settings)           # the capture prints keys in FortiOS order
            order += [k for k in sec.body.settings if k not in order]
            for key, setting in csec.body.settings.items():
                if key in keep and key not in chosen:
                    chosen[key] = Line(self.capture.lines[offset + setting.line - 1], "capture", offset + setting.line)
                elif key not in keep:
                    n = offset + setting.line
                    self.omit(self.capture, n, n, "system global", "capture_setting_not_retained",
                              "system-global setting printed by show full-configuration (explicit or default value) outside the "
                              "declared lab scope: no verified preparation rule, not assessed by the selected controls", key=key)
        not_found = [k for k in keep if k not in chosen]
        self.emit(self.export.lines[sec.line - 1], "export", sec.line)
        for key in order:
            if key in chosen:
                self.out.append(chosen[key])
        self.emit(self.export.lines[sec.end_line - 1], "export", sec.end_line)
        self.retained_sections.append({"section": "system global", "basis": "hostname (forwarding model) plus the administrative "
                                       "settings assessed by the selected controls, each from the first source that states it; "
                                       f"not stated by any source and therefore absent: {not_found or 'none'}"})
        if not_found:
            self.notes.append(f"system global: {not_found} are not stated by any recorded source and stay absent (compliance "
                              f"reports them as not stated / Unknown).")

    # ---- whole sections that a capture may state more completely than the export
    def build_capture_section(self, command: str, path: str, prefer: str, position_note: str) -> None:
        """prefer="capture": the capture prints the complete form (show full-configuration) and is retained; the exported
        block, if any, is checked key by key and recorded as superseded. prefer="export": both are plain `show` output, the
        export is retained and the capture only has to agree."""
        cap = self.section_of_capture(command, path)
        exp = self.only_section(path)
        if cap is None and exp is None:
            self.notes.append(f"{path}: not stated by any recorded source; absent (reported as not stated / Unknown by the "
                              f"controls that read it).")
            return
        if cap is not None and exp is not None:
            csec, _ = cap
            problems = compare_blocks(f"{path} (export vs capture)", exp.body, csec.body)
            if problems:
                raise BuildError(f"{self.asset_id}: material conflict between sources — " + "; ".join(problems))
            self.conflicts_checked.append({"section": path, "method": "keys both sources print must agree",
                                           "keys_compared": sorted(set(exp.body.settings) & set(csec.body.settings)), "result": "no conflict"})
        if cap is not None and (prefer == "capture" or exp is None):
            csec, offset = cap
            if exp is not None:
                self.omit(self.export, exp.line, exp.end_line, path, "superseded_by_capture",
                          "the same block as exported; retained from the capture, which prints the complete form, after checking "
                          "every shared key for agreement")
            self.emit_range(self.capture, offset + csec.line, offset + csec.end_line)
            self.retained_sections.append({"section": path, "basis": f"whole block from the capture `{command}`; {position_note}"})
            return
        self.emit_range(self.export, exp.line, exp.end_line)
        basis = "whole block as exported" + ("; the capture prints the same block (checked)" if cap is not None else "")
        self.retained_sections.append({"section": path, "basis": basis})

    # ---- system interface
    def build_interfaces(self) -> None:
        sec = self.only_section("system interface")
        if sec is None:
            raise BuildError(f"{self.asset_id}: export has no `config system interface`")
        cap = self.section_of_capture("show system interface", "system interface")
        if cap is not None:
            csec, _ = cap
            problems = []
            if csec.edit_order != sec.edit_order:
                problems.append(f"system interface: entries differ ({sec.edit_order} vs {csec.edit_order})")
            for name in sec.edit_order:
                if name in csec.edits:
                    a, b = sec.edits[name], csec.edits[name]
                    if set(a.settings) != set(b.settings):
                        problems.append(f"system interface `{name}`: keys differ")
                    problems += compare_blocks(f"system interface `{name}`", a, b)
            if problems:
                raise BuildError(f"{self.asset_id}: material conflict between sources — " + "; ".join(problems))
            self.conflicts_checked.append({"section": "system interface", "method": "same entries, same keys, same values",
                                           "keys_compared": sec.edit_order, "result": "no conflict"})
        scope = self.retention.get("interface_scope", "all")
        lab = set(self.retention.get("lab_interfaces") or [])
        self.emit(self.export.lines[sec.line - 1], "export", sec.line)
        kept, dropped = [], []
        for name in sec.edit_order:
            block = sec.edits[name]
            mode = block.settings.get("mode")
            dynamic = mode is not None and mode.values and mode.values[0] in ("dhcp", "pppoe")
            hard_switch = block.settings.get("type") is not None and block.settings["type"].values == ["hard-switch"]
            relevant = name in lab or name in self.cabled or self.referenced_outside_interfaces(name)
            if scope == "lab" and name not in lab:
                self.omit(self.export, block.line, block.end_line, "system interface", "interface_outside_lab_scope",
                          "interface entry outside the cabled lab interfaces (spec interface_scope=lab)", edit=name)
                dropped.append(name)
                continue
            if dynamic and relevant:
                raise BuildError(f"{self.asset_id}: interface {name} uses dynamic addressing ({mode.values[0]}) and is cabled, a lab "
                                 f"interface or referenced by a retained setting — no verified model handles it; decide before building")
            if dynamic:
                self.omit(self.export, block.line, block.end_line, "system interface", "dynamic_addressing_not_modelled",
                          "interface entry with DHCP/PPPoE addressing: no verified model handles dynamic addressing and the forwarding "
                          "engine rejects the mode line; the entry is not cabled, not a lab interface and not referenced by any retained "
                          "setting, so it is left out of the scoped configuration (its allowaccess evidence with it) rather than shown "
                          "to the engine as a static-looking entry", edit=name)
                dropped.append(name)
                continue
            if hard_switch and relevant:
                raise BuildError(f"{self.asset_id}: hardware-switch interface {name} is cabled, a lab interface or referenced by a "
                                 f"retained setting — it must stay and be reported unsupported; decide before building")
            if hard_switch:
                self.omit(self.export, block.line, block.end_line, "system interface", "hardware_switch_interface",
                          "hardware-switch interface entry: its member ports are defined in system virtual-switch (omitted with it); "
                          "no address, not cabled, not a lab interface and not referenced by any retained setting (checked); the "
                          "forwarding engine cannot read a hard-switch entry, so the whole feature is left out of the scoped "
                          "configuration (its allowaccess evidence with it)", edit=name)
                dropped.append(name)
                continue
            self.emit_range(self.export, block.line, block.end_line)
            kept.append(name)
        self.emit(self.export.lines[sec.end_line - 1], "export", sec.end_line)
        self.retained_sections.append({"section": "system interface", "basis": f"entries {kept}, every line (left out with a recorded "
                                       f"reason: {dropped or 'none'}); the forwarding engine receives the prepared copy (allowaccess/role "
                                       "blanked) — see services/preparation.py"})

    def referenced_outside_interfaces(self, name: str) -> bool:
        """True when `name` is a value of any setting outside `system interface` and the hardware-switch definition sections."""
        skip = {"system interface", "system virtual-switch", "system physical-switch", "system switch-interface"}
        def in_block(block) -> bool:
            if block is None:
                return False
            return any(name in st.values for st in block.settings.values()) or any(in_section(c) for c in block.children)

        def in_section(section) -> bool:
            return in_block(section.body) or any(in_block(section.edits[n]) for n in section.edit_order)

        return any(in_section(sec) for sec in self.config.sections if sec.path not in skip)

    # ---- system admin with redaction
    def build_admin(self) -> None:
        sec = self.only_section("system admin")
        if sec is None:
            self.notes.append("system admin: absent from the export.")
            return
        for n in range(sec.line, sec.end_line + 1):
            text = self.export.lines[n - 1]
            m = re.match(r"^(\s*)set (\S+) (.*)$", text)
            if m and SECRET_KEYS.search(m.group(2)):
                indent, key, value = m.groups()
                prefix = "ENC " if value.startswith("ENC ") else ""
                self.emit(f"{indent}set {key} {prefix}{MARKER}", "export", n)
                edit = next((name for name, b in sec.edits.items() if b.line <= n <= (b.end_line or n)), None)
                self.redactions.append({"source": "export", "source_line": n, "section": "system admin", "edit": edit, "key": key,
                                        "marker": MARKER, "note": package_provenance.REDACTION_NOTE})
            else:
                self.emit(text, "export", n)
        self.retained_sections.append({"section": "system admin", "basis": "every entry; secret values replaced by the marker "
                                       f"{MARKER} (recorded under redactions); trusthosts, profiles and VDOM assignments kept"})

    # ---- objects referenced by the policies
    def build_objects_and_policies(self) -> None:
        pol = self.only_section("firewall policy")
        if pol is None:
            raise BuildError(f"{self.asset_id}: export has no `config firewall policy`")
        cap = self.section_of_capture("show firewall policy", "firewall policy")
        if cap is not None:
            csec, _ = cap
            cap_lines = self.capture_cmds["show firewall policy"][1][csec.line - 1: csec.end_line]
            if normalized(section_text(self.export, pol)) != normalized(cap_lines):
                raise BuildError(f"{self.asset_id}: material conflict — the policy table in the capture differs from the export")
            self.conflicts_checked.append({"section": "firewall policy", "method": "byte-equal after whitespace normalisation",
                                           "keys_compared": pol.edit_order, "result": "no conflict"})
        addr_refs, svc_refs, schedules = set(), set(), set()
        for name in pol.edit_order:
            block = pol.edits[name]
            extra = sorted(set(block.settings) - POLICY_KEYS)
            if extra:
                raise BuildError(f"{self.asset_id}: policy {name} uses {extra}: outside the verified lab scope (profiles, NAT, "
                                 f"users or shaping) — decide before building")
            for key in ("srcaddr", "dstaddr"):
                addr_refs |= set(block.settings[key].values) if key in block.settings else set()
            svc_refs |= set(block.settings["service"].values) if "service" in block.settings else set()
            schedules |= set(block.settings["schedule"].values) if "schedule" in block.settings else set()
        if schedules - {"always"}:
            raise BuildError(f"{self.asset_id}: policies use schedules {sorted(schedules)}: only `always` is in the verified scope")
        sched = self.only_section("firewall schedule recurring")
        if sched is not None and "always" in schedules:
            days = set((sched.edits.get("always") or Block("always", 0)).settings.get("day").values) if sched.edits.get("always") and \
                sched.edits["always"].settings.get("day") else set()
            if days != {"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}:
                raise BuildError(f"{self.asset_id}: schedule `always` does not cover all seven days ({sorted(days)})")

        def retain_table(path: str, wanted: set[str], member_key: str | None) -> set[str]:
            """Emit the referenced entries of a table; follow groups through member_key. Returns names not found here."""
            sec = self.only_section(path)
            if sec is None:
                return wanted
            if sec.problems:
                raise BuildError(f"{self.asset_id}: `config {path}` has unreadable lines: {sec.problems[0]}")
            found = set()
            pending = set(wanted)
            while True:
                new = {n for n in pending if n in sec.edits} - found
                if not new:
                    break
                found |= new
                pending = set()
                if member_key:
                    for n in new:
                        pending |= set(sec.edits[n].settings[member_key].values) if member_key in sec.edits[n].settings else set()
                    wanted |= pending
            if not found:
                self.omit(self.export, sec.line, sec.end_line, path, "not_referenced_object",
                          "no entry of this table is referenced by a retained policy")
                return wanted - found
            self.emit(self.export.lines[sec.line - 1], "export", sec.line)
            for name in sec.edit_order:
                block = sec.edits[name]
                if name in found:
                    self.emit_range(self.export, block.line, block.end_line)
                else:
                    self.omit(self.export, block.line, block.end_line, path, "not_referenced_object",
                              "object not referenced by any retained policy (directly or through a group)", edit=name)
            self.emit(self.export.lines[sec.end_line - 1], "export", sec.end_line)
            self.retained_sections.append({"section": path, "basis": f"entries referenced by the retained policies: {sorted(found)}"})
            return wanted - found

        left = retain_table("firewall address", set(addr_refs), None)
        left = retain_table("firewall addrgrp", left, "member")
        if left:
            raise BuildError(f"{self.asset_id}: policies reference address objects not found in the export: {sorted(left)}")
        left = retain_table("firewall service group", set(svc_refs), "member")
        custom = {n for n in svc_refs | left}
        left = retain_table("firewall service custom", custom, None)
        if left:
            raise BuildError(f"{self.asset_id}: policies reference services not found in the export: {sorted(left)}")
        self.emit_range(self.export, pol.line, pol.end_line)
        self.retained_sections.append({"section": "firewall policy", "basis": f"every entry, every line: {pol.edit_order}"})

    def build_static_routes(self) -> None:
        sec = self.only_section("router static")
        if sec is None:
            self.notes.append("router static: absent from the export.")
            return
        self.emit_range(self.export, sec.line, sec.end_line)
        self.retained_sections.append({"section": "router static", "basis": "whole section"})

    # ---- everything else
    def omit_rest(self) -> None:
        emitted = {(l.source, l.source_line) for l in self.out}
        for sec in self.config.sections:
            code, assessment = family_of(sec.path)
            if code == RETAIN:
                continue
            if FORWARDING_FAMILIES.match(sec.path) and block_has_statements(self.export, sec):
                raise BuildError(f"{self.asset_id}: `config {sec.path}` is configured: it may shape forwarding and needs a "
                                 f"decision before building")
            if code == "routing_process_unconfigured" and block_has_statements(self.export, sec):
                raise BuildError(f"{self.asset_id}: `config {sec.path}` holds statements: a routing process may be configured")
            if code == "utm_profile_unreferenced":
                pass  # the policy key allow-list above already proved no retained policy references a profile
            secrets = code == "secret_material" or any(SECRET_SCAN[0].search(l) or SECRET_SCAN[1].search(l)
                                                      for l in section_text(self.export, sec))
            if secrets and code != "secret_material":
                assessment += "; the block also holds secret material"
            self.omit(self.export, sec.line, sec.end_line, sec.path, code, assessment, secrets=secrets)
        # FORWARDING_FAMILIES present but empty are recorded too (they matched a family above or stop the build when unmapped)
        # Header and blank lines between sections are not configuration; nothing else may be left unaccounted for.
        covered = {(o.source, n) for o in self.omitted for n in range(o.first_line, o.last_line + 1)} | emitted
        for n, text in enumerate(self.export.lines, start=1):
            if text.strip() and not text.startswith("#") and ("export", n) not in covered:
                raise BuildError(f"{self.asset_id}: export line {n} is neither retained nor recorded as omitted: {text!r}")
        self.omitted.sort(key=lambda o: (o.source != "export", o.first_line))

    def header(self) -> None:
        for n, text in enumerate(self.export.lines, start=1):
            if text.startswith("#"):
                self.emit(text, "export", n)
            else:
                break

    def build(self) -> str:
        self.header()
        self.build_global()
        self.build_capture_section("show full-configuration system auto-install", "system auto-install", "capture",
                                   "placed after system global (it is absent from a `show` export because every value is a default)")
        self.build_interfaces()
        self.build_capture_section("show system password-policy", "system password-policy", "export", "same position as in the export")
        self.build_admin()
        self.build_objects_and_policies()
        self.build_static_routes()
        self.omit_rest()
        text = "\n".join(l.text for l in self.out) + "\n"
        cfg = parse(text)
        if cfg.problems:
            p = cfg.problems[0]
            raise BuildError(f"{self.asset_id}: the reconstructed file does not parse cleanly: {p['problem']} at line {p['line']}: {p['text']}")
        for n, l in enumerate(text.split("\n"), start=1):
            if MARKER in l:
                continue
            for pattern in SECRET_SCAN:
                if pattern.search(l):
                    raise BuildError(f"{self.asset_id}: secret-looking text survived in line {n}: {l.strip()[:60]}")
        return text

    def record(self, output_rel: str, text: str, proven: Path | None) -> dict[str, Any]:
        prepared, excluded, ignored, reason = preparation.prepare_text(text, self.cabled)   # the device's own cabling, as the app passes it
        if reason:
            raise BuildError(f"{self.asset_id}: the preparation refused the reconstructed file: {reason}")
        delta = None
        if proven is not None:
            proven_lines = {l.strip() for l in proven.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()}
            new_lines = {l.strip() for l in prepared.splitlines() if l.strip()}
            additions, removals = sorted(new_lines - proven_lines), sorted(proven_lines - new_lines)
            allowed = [re.compile(p) for p in self.spec.get("expected_engine_additions", [])]
            bad = [a for a in additions if not any(r.match(a) for r in allowed)]
            if removals or bad:
                raise BuildError(f"{self.asset_id}: the engine copy differs from the proven analysis copy beyond the expected "
                                 f"additions — removed: {removals[:5]} unexpected: {bad[:5]}")
            delta = {"proven_file": str(self.device.get("proven_engine_copy")), "proven_sha256": sha256_file(proven),
                     "basis": self.spec.get("expected_engine_additions_basis"),
                     "method": "set of non-blank trimmed lines of the prepared copy versus the analysis copy the engine already "
                               "accepted (revision 03 evidence); every addition matched an expected pattern, nothing removed",
                     "additions": additions, "removals": removals}
        sources = [{"id": self.export.id, "file": self.export.file, "sha256": self.export.sha256, "kind": self.export.kind,
                    "collected": "timestamp not recorded by the device (clock at year 2000); see PACKAGE_PROVENANCE.md"}]
        if self.capture:
            sources.append({"id": self.capture.id, "file": self.capture.file, "sha256": self.capture.sha256, "kind": self.capture.kind,
                            "collected": "timestamp not recorded; not collected simultaneously with the export"})
        return {
            "file": output_rel, "asset_id": self.asset_id, "sha256": sha256_text(text), "line_count": text.count("\n"),
            "label": LABEL, "sources": sources,
            "source_relationship": self.device.get("source_relationship"),
            "line_map": [[i, l.source, l.source_line] for i, l in enumerate(self.out, start=1)],
            "retained_sections": self.retained_sections,
            "omitted": [o.as_record() for o in self.omitted],
            "reason_codes": {o.reason_code: o.assessment for o in self.omitted},
            "redactions": [{"line": next(i for i, l in enumerate(self.out, start=1) if l.source == r["source"] and l.source_line == r["source_line"]),
                            **r} for r in self.redactions],
            "conflicts_checked": self.conflicts_checked,
            "preparation_preview": {"version": preparation.PREPARATION_VERSION, "excluded_lines": [e["line"] for e in excluded],
                                    "excluded_kinds": sorted({e["kind"] for e in excluded}),
                                    "ignored_sections": [i["section"] for i in ignored]},
            "engine_copy_delta": delta,
            "notes": self.notes,
        }


# ------------------------------------------------------------------ Cisco switch: redact only
def redact_cisco(text: str) -> tuple[str, list[dict]]:
    out, redactions = [], []
    for n, line in enumerate(text.split("\n"), start=1):
        m = CISCO_SECRET_LINES.match(line)
        if m and MARKER not in line:
            indent, head, _value, tail = m.groups()
            out.append(f"{indent}{head}{MARKER}{tail}")
            redactions.append({"line": n, "source": "running-config capture", "source_line": n, "key": head.strip(), "marker": MARKER,
                               "note": package_provenance.REDACTION_NOTE})
        else:
            out.append(line)
    return "\n".join(out), redactions


# ------------------------------------------------------------------ package assembly
def build(spec_path: Path, sources_root: Path, out_root: Path, snapshot_at: str | None) -> Path:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    base = sources_root / spec["base_package"]
    if not base.is_dir():
        raise BuildError(f"base package not found: {base}")
    name = spec["package_name"]
    target = out_root / name
    if target.exists():
        raise BuildError(f"output already exists, refusing to overwrite: {target}")
    target.mkdir(parents=True)
    retention = spec["retention"]
    files_record: list[dict] = []
    summary_lines: list[str] = []

    # 1. the firewalls
    base_assets = json.loads((base / "assets.json").read_text(encoding="utf-8"))
    cables = preparation.cabled_interfaces(base / "network")
    for device in spec["devices"]:
        node = next(a for a in base_assets["assets"] if a["id"] == device["asset_id"])["batfish_node"].lower()
        b = DeviceBuild(spec, device, sources_root, retention, cables.get(node, frozenset()))
        text = b.build()
        out_file = target / device["output"]
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(text, encoding="utf-8", newline="\n")
        proven = sources_root / device["proven_engine_copy"] if device.get("proven_engine_copy") else None
        rec = b.record(device["output"], text, proven)
        files_record.append(rec)
        asset = next(a for a in base_assets["assets"] if a["id"] == device["asset_id"])
        if b.config.header["version"] != asset["software"]["version"]:
            raise BuildError(f"{device['asset_id']}: header says {b.config.header['version']} but assets.json declares "
                             f"{asset['software']['version']}")
        host = re.search(r'^\s*set hostname "([^"]+)"', text, re.M)
        if not host or host.group(1).lower() != asset["batfish_node"]:
            raise BuildError(f"{device['asset_id']}: hostname in the reconstructed file does not match batfish_node")
        summary_lines.append(f"{device['asset_id']}: {rec['line_count']} lines, {len(rec['omitted'])} omitted ranges, "
                             f"{len(rec['redactions'])} redactions, preparation blanks lines {rec['preparation_preview']['excluded_lines']}")

    # 2. the switch (redaction only; the running configuration itself is unchanged)
    for sw in spec.get("cisco", []):
        src = sources_root / sw["source"]
        raw = src.read_text(encoding="utf-8")
        text, redactions = redact_cisco(raw)
        out_file = target / sw["output"]
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(text, encoding="utf-8", newline="\n")
        files_record.append({"file": sw["output"], "asset_id": sw["asset_id"], "sha256": sha256_text(text), "line_count": text.count("\n"),
                             "label": "Cisco IOS running configuration as captured; password hashes replaced by the marker",
                             "sources": [{"id": "capture", "file": sw["source"], "sha256": sha256_file(src),
                                          "kind": "running configuration extracted from the console log", "collected": "see base package README"}],
                             "line_map": None, "retained_sections": [{"section": "all", "basis": "unchanged apart from redactions"}],
                             "omitted": [], "redactions": redactions, "conflicts_checked": [], "engine_copy_delta": None, "notes": []})
        summary_lines.append(f"{sw['asset_id']}: {len(redactions)} redactions")

    # 3. files copied unchanged from the base package
    for rel in spec.get("copy", []):
        src = base / rel
        if not src.is_file():
            raise BuildError(f"file to copy not found in base package: {rel}")
        dst = target / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    for rel in spec.get("evidence_raw", []):
        src = sources_root / rel
        if not src.is_file():
            raise BuildError(f"evidence file not found: {rel}")
        dst = target / "evidence" / "raw" / Path(rel).name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)

    # 4. assets.json: same assets, scoped model type, provenance text pointing at the record
    assets = json.loads(json.dumps(base_assets))
    for device in spec["devices"]:
        asset = next(a for a in assets["assets"] if a["id"] == device["asset_id"])
        asset["model_type"] = package_provenance.SCOPED_MODEL_TYPE
        asset["software"]["provenance"] = (f"#config-version header of {device['output']} (scoped lab configuration reconstructed "
                                           f"from {Path(device['export']).name}" + (f" and {Path(device['capture']).name}" if device.get("capture") else "")
                                           + "; see transformations.json and PACKAGE_PROVENANCE.md)")
    (target / "assets.json").write_text(json.dumps(assets, indent=2) + "\n", encoding="utf-8")

    # 5. manifest
    base_manifest = json.loads((base / "manifest.json").read_text(encoding="utf-8"))
    manifest = dict(base_manifest)
    manifest["name"] = spec["manifest_name"]
    manifest["snapshot_at"] = snapshot_at or dt.datetime.now(dt.timezone.utc).isoformat()
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # 6. transformations.json (schema 2) and the human-readable provenance
    doc = {"schema_version": package_provenance.SCHEMA_VERSION, "generator": "backend/tools/physical_lab/build_scoped_package.py",
           "spec": spec_path.name, "label": LABEL, "provenance_file": "PACKAGE_PROVENANCE.md",
           "scenario": spec.get("scenario"), "base_package": spec["base_package"], "files": files_record}
    (target / package_provenance.FILE_NAME).write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
    (target / "PACKAGE_PROVENANCE.md").write_text(provenance_markdown(spec, doc, manifest), encoding="utf-8")
    (target / "README.txt").write_text(spec["readme"].rstrip() + "\n", encoding="utf-8")

    # 7. self-checks on the finished folder
    for path in sorted(p for p in target.rglob("*") if p.is_file()):
        if path.suffix in (".cfg", ".txt", ".json", ".md", ".conf", ".log"):
            for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").split("\n"), start=1):
                if MARKER in line:
                    continue
                for pattern in SECRET_SCAN:
                    if pattern.search(line):
                        raise BuildError(f"secret-looking text in the distributable {path.relative_to(target)} line {n}")
    report = check_package(target)
    if report["result"] != "ready":
        raise BuildError("the finished package fails the static package check: " + json.dumps(report["issues"]))
    fortios60 = next((p for p in catalogue_profiles().values() if p["applies_to"]["vendor"] == "fortios" and
                      str(p["applies_to"]["min_version"]).startswith("6.0")), None)
    verdicts: dict[str, dict[str, str]] = {}
    if fortios60 is not None:
        for device in spec["devices"]:
            asset = next(a for a in assets["assets"] if a["id"] == device["asset_id"])
            outcome = assess_device(asset, (target / device["output"]).read_text(encoding="utf-8"), fortios60)
            verdicts[device["asset_id"]] = {r["recommendation_id"]: f"{r['verdict']} ({r['reason_code']})" for r in outcome["results"]}
    hashes = {str(p.relative_to(target)).replace("\\", "/"): sha256_file(p) for p in sorted(target.rglob("*")) if p.is_file()}
    (target / "FILE_SHA256.json").write_text(json.dumps(hashes, indent=1) + "\n", encoding="utf-8")

    # 8. zip
    zip_path = out_root / f"{name}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(target.rglob("*")):
            if p.is_file():
                z.write(p, f"{name}/{p.relative_to(target).as_posix()}")
    print(f"built {zip_path}")
    for line in summary_lines:
        print("  " + line)
    print("  package check:", report["result"], [i["code"] for i in report["issues"]])
    for dev, v in verdicts.items():
        print(f"  compliance preview {dev} ({fortios60['id']}):", json.dumps(v))
    return zip_path


def provenance_markdown(spec: dict, doc: dict, manifest: dict) -> str:
    out = [f"# Package provenance — {spec['package_name']}", "", LABEL, "",
           f"Scenario: {spec.get('scenario')}. Base package (assets, cabling, requirements, evidence records): `{spec['base_package']}`.",
           f"Manifest `snapshot_at` ({manifest['snapshot_at']}) is the BUILD time of this package, not an observation time.", "",
           "## Sources and how they relate", ""]
    for f in doc["files"]:
        out.append(f"### `{f['file']}` ({f['asset_id']}) — sha256 `{f['sha256']}`")
        for s in f["sources"]:
            out.append(f"- source `{s['id']}`: `{s['file']}` sha256 `{s['sha256']}` — {s['kind']}; collected: {s['collected']}")
        if f.get("source_relationship"):
            out.append(f"- relationship: {f['source_relationship']}")
        for c in f.get("conflicts_checked") or []:
            out.append(f"- overlap check `{c['section']}`: {c['method']} → {c['result']} ({len(c['keys_compared'])} compared)")
        out.append("")
        out.append("Retained:")
        for r in f.get("retained_sections") or []:
            out.append(f"- `{r['section']}`: {r['basis']}")
        if f.get("redactions"):
            out.append("")
            out.append("Redacted (value replaced by `" + MARKER + "`; " + package_provenance.REDACTION_NOTE + "):")
            for r in f["redactions"]:
                where = f"`{r.get('section')}`" + (f" edit `{r.get('edit')}`" if r.get("edit") else "")
                out.append(f"- line {r['line']}: {where} key `{r['key']}` (source line {r['source_line']})")
        if f.get("omitted"):
            by_code: dict[str, list[dict]] = {}
            for o in f["omitted"]:
                by_code.setdefault(o["reason_code"], []).append(o)
            out.append("")
            out.append(f"Omitted ({len(f['omitted'])} source ranges; each hashed in transformations.json):")
            for code, items in by_code.items():
                keys = sorted({o["key"] for o in items if o.get("key")})
                secs = sorted({o["section"] for o in items})
                where = (f"Keys: {', '.join(keys[:12])}" + (f" … ({len(keys)} in all)" if len(keys) > 12 else "")) if keys else \
                        (f"Sections: {', '.join(secs[:12])}" + (" …" if len(secs) > 12 else ""))
                out.append(f"- `{code}` ×{len(items)}: {f['reason_codes'][code]}. {where}")
        if f.get("engine_copy_delta"):
            d = f["engine_copy_delta"]
            out.append("")
            out.append(f"Engine copy versus the proven analysis copy `{d['proven_file']}`: nothing removed; additions: "
                       + (", ".join(f"`{a}`" for a in d["additions"]) or "none") + f". Basis: {d.get('basis')}")
        if f.get("preparation_preview"):
            p = f["preparation_preview"]
            out.append(f"Preparation (version {p['version']}) blanks lines {p['excluded_lines']} for the engine copy only "
                       f"({', '.join(p['excluded_kinds'])}); engine-ignored sections present: {p['ignored_sections'] or 'none'}.")
        for n in f.get("notes") or []:
            out.append(f"- note: {n}")
        out.append("")
    out += ["## What this package is not", "",
            "- Not a complete FortiGate export: omitted ranges are listed by source line and hash; the unredacted originals stay "
            "outside this package.",
            "- Not evidence of the devices' live state: configuration text only; service/link records keep their own dates.",
            "- Not a claim of universal FortiOS support: the retention rules and preparation rules were verified for these two "
            "exports and this engine build only.",
            "- A verdict can rest only on a retained line. A setting that no recorded source states stays absent and is reported "
            "as not stated / Unknown; a redacted value is never evidence of anything about the secret.", ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--spec", required=True, type=Path)
    ap.add_argument("--sources", required=True, type=Path, help="folder holding the extracted source packages")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--snapshot-at", default=None, help="manifest snapshot_at (ISO-8601); default: now, UTC")
    args = ap.parse_args(argv)
    build(args.spec, args.sources.resolve(), args.out.resolve(), args.snapshot_at)
    return 0


if __name__ == "__main__":
    sys.exit(main())
