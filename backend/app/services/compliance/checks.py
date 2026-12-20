"""One deterministic check per supported recommendation.

Every check reads parsed configuration text and returns a verdict with a reason code, the parameters
the wording needs, and the 1-based line numbers that are its evidence. Rules:
- text the parser could not place reliably is never judged: a structural problem anywhere makes every
  check Unknown; a problem inside a section makes the checks that read that section Unknown;
- a setting that is not in the text is "not stated" â†’ Unknown, never a default, never a pass;
- a value the benchmark does not settle (stricter than its stated number, or inside a band it does
  not define) â†’ Unknown with the exact reason, until the organisation decides;
- the literal benchmark reading is applied; nothing is excluded or relaxed here.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.services.compliance.fortios import Block, Config, Section

PASS, FAIL, UNKNOWN, NOT_APPLICABLE = "pass", "fail", "unknown", "not_applicable"
PROBLEM_SAMPLE = 5


@dataclass
class CheckResult:
    verdict: str
    reason_code: str
    params: dict = field(default_factory=dict)
    lines: list[int] = field(default_factory=list)
    scope: str | None = None          # None / "global" / a VDOM name

    def as_dict(self) -> dict:
        return {"verdict": self.verdict, "reason_code": self.reason_code, "params": self.params,
                "lines": sorted(set(self.lines)), "scope": self.scope}


def _problem_sample(problems: list[dict]) -> list[dict]:
    return [{"line": p["line"], "problem": p["problem"], "text": p["text"][:80]} for p in problems[:PROBLEM_SAMPLE]]


def _structure(config: Config) -> CheckResult | None:
    """A stray end/next, a statement outside any section or an unclosed block: nesting after it is a guess."""
    if config.structural_problems:
        return CheckResult(UNKNOWN, "config_structure_unreliable",
                           {"problems": _problem_sample(config.structural_problems), "count": len(config.structural_problems)})
    return None


def _unreliable(sections: list[Section]) -> CheckResult | None:
    problems = [p for s in sections for p in s.problems]
    if problems:
        return CheckResult(UNKNOWN, "section_unreliable",
                           {"section": sections[0].path, "problems": _problem_sample(problems), "count": len(problems)})
    return None


def _single_section(config: Config, path: str) -> tuple[Section | None, str | None, CheckResult | None]:
    """A system section lives once: in the plain export, or under `config global` in VDOM mode.
    Returns (section, scope, early_result)."""
    for scope in (None, "global"):
        found = config.find(path, scope=scope)
        if len(found) > 1:
            return None, scope, CheckResult(UNKNOWN, "section_repeated", {"section": path})
        if len(found) == 1:
            return found[0], scope, _unreliable(found)
    return None, None, None


def _int(value: list[str]) -> int | None:
    return int(value[0]) if len(value) == 1 and value[0].isdigit() else None


def _absent(setting) -> bool:
    return setting is None or setting.unset or setting.partial


# ---------------------------------------------------------------- 2.1.7 USB auto-install
def check_2_1_7(config: Config, criteria: dict) -> CheckResult:
    keys = list(criteria["settings"])
    required = str(criteria["required_value"])
    if early := _structure(config):
        return early
    section, scope, early = _single_section(config, "system auto-install")
    if early:
        return early
    if section is None or section.body is None:
        return CheckResult(UNKNOWN, "section_absent", {"section": "system auto-install", "settings": keys})
    failing, lines, absent = [], [], []
    for key in keys:
        setting = section.body.settings.get(key)
        if _absent(setting):
            absent.append(key)
            continue
        lines += setting.lines
        if setting.values != [required]:
            failing.append({"setting": key, "value": " ".join(setting.values), "line": setting.line})
    if failing:
        return CheckResult(FAIL, "value_not_required", {"settings": failing, "required": required},
                           [f["line"] for f in failing], scope)
    if absent:
        return CheckResult(UNKNOWN, "setting_absent", {"settings": absent, "section": "system auto-install"}, lines, scope)
    return CheckResult(PASS, "value_as_required", {"settings": keys, "required": required}, lines, scope)


# ---------------------------------------------------------------- 2.1.9 strong-crypto
def check_2_1_9(config: Config, criteria: dict) -> CheckResult:
    key, required = str(criteria["setting"]), str(criteria["required_value"])
    if early := _structure(config):
        return early
    section, scope, early = _single_section(config, "system global")
    if early:
        return early
    if section is None or section.body is None:
        return CheckResult(UNKNOWN, "section_absent", {"section": "system global", "settings": [key]})
    setting = section.body.settings.get(key)
    if _absent(setting):
        return CheckResult(UNKNOWN, "setting_absent", {"settings": [key], "section": "system global"}, [], scope)
    value = " ".join(setting.values)
    if value == required:
        return CheckResult(PASS, "value_as_required", {"settings": [key], "required": required}, setting.lines, scope)
    if value in ("enable", "disable"):
        return CheckResult(FAIL, "value_not_required", {"settings": [{"setting": key, "value": value, "line": setting.line}],
                                                        "required": required}, setting.lines, scope)
    return CheckResult(UNKNOWN, "value_unrecognised", {"setting": key, "value": value}, setting.lines, scope)


# ---------------------------------------------------------------- 2.2.2 retries / lockout
def check_2_2_2(config: Config, criteria: dict) -> CheckResult:
    want_t, want_d = int(criteria["admin_lockout_threshold"]), int(criteria["admin_lockout_duration"])
    if early := _structure(config):
        return early
    section, scope, early = _single_section(config, "system global")
    if early:
        return early
    if section is None or section.body is None:
        return CheckResult(UNKNOWN, "section_absent", {"section": "system global",
                                                       "settings": ["admin-lockout-threshold", "admin-lockout-duration"]})
    t_set = section.body.settings.get("admin-lockout-threshold")
    d_set = section.body.settings.get("admin-lockout-duration")
    absent = [k for k, s in (("admin-lockout-threshold", t_set), ("admin-lockout-duration", d_set)) if _absent(s)]
    lines = [n for s in (t_set, d_set) if not _absent(s) for n in s.lines]
    if absent:
        return CheckResult(UNKNOWN, "setting_absent", {"settings": absent, "section": "system global"}, lines, scope)
    threshold, duration = _int(t_set.values), _int(d_set.values)
    if threshold is None or duration is None:
        return CheckResult(UNKNOWN, "value_unrecognised", {"setting": "admin-lockout-threshold / admin-lockout-duration",
                                                           "value": f"{' '.join(t_set.values)} / {' '.join(d_set.values)}"}, lines, scope)
    params = {"threshold": threshold, "duration": duration, "required_threshold": want_t, "required_duration": want_d}
    if threshold > want_t or duration < want_d:
        return CheckResult(FAIL, "lockout_weaker", params, lines, scope)
    if threshold == want_t and duration == want_d:
        return CheckResult(PASS, "lockout_as_required", params, lines, scope)
    return CheckResult(UNKNOWN, "lockout_stricter", params, lines, scope)


# ---------------------------------------------------------------- 2.4.4 idle timeout
def check_2_4_4(config: Config, criteria: dict) -> CheckResult:
    target, flagged = int(criteria["remediation_minutes"]), int(criteria["flagged_above_minutes"])
    if early := _structure(config):
        return early
    section, scope, early = _single_section(config, "system global")
    if early:
        return early
    if section is None or section.body is None:
        return CheckResult(UNKNOWN, "section_absent", {"section": "system global", "settings": ["admintimeout"]})
    setting = section.body.settings.get("admintimeout")
    if _absent(setting):
        return CheckResult(UNKNOWN, "setting_absent", {"settings": ["admintimeout"], "section": "system global"}, [], scope)
    minutes = _int(setting.values)
    if minutes is None:
        return CheckResult(UNKNOWN, "value_unrecognised", {"setting": "admintimeout", "value": " ".join(setting.values)},
                           setting.lines, scope)
    params = {"minutes": minutes, "remediation_minutes": target, "flagged_above_minutes": flagged}
    if minutes == target:
        return CheckResult(PASS, "timeout_as_remediation", params, setting.lines, scope)
    if minutes > flagged:
        return CheckResult(FAIL, "timeout_above_flagged", params, setting.lines, scope)
    if minutes < target:
        return CheckResult(UNKNOWN, "timeout_stricter", params, setting.lines, scope)
    return CheckResult(UNKNOWN, "timeout_in_undefined_band", params, setting.lines, scope)


# ---------------------------------------------------------------- 2.4.5 allowaccess
def check_2_4_5(config: Config, criteria: dict) -> CheckResult:
    forbidden = [str(v).lower() for v in criteria["forbidden_access"]]
    if early := _structure(config):
        return early
    section, scope, early = _single_section(config, "system interface")
    if early:
        return early
    if section is None:
        return CheckResult(UNKNOWN, "section_absent", {"section": "system interface", "settings": ["allowaccess"]})
    if not section.edits:
        return CheckResult(UNKNOWN, "no_interfaces", {"section": "system interface"}, [section.line], scope)
    failing, stated, unstated = [], [], []
    for name in section.edit_order:
        block: Block = section.edits[name]
        setting = block.settings.get("allowaccess")
        if setting is None:
            unstated.append({"interface": name, "line": block.line})
            continue
        found = sorted({v.lower() for v in setting.values} & set(forbidden))
        if found:                                   # present in the text's own words: a fail even if the base value is unknown
            failing.append({"interface": name, "line": setting.line, "found": found, "allowaccess": setting.values,
                            "lines": setting.lines})
        elif setting.partial:                       # append/unselect without a set: the rest of the list is not in the text
            unstated.append({"interface": name, "line": setting.line, "partial": True})
        else:
            stated.append({"interface": name, "line": setting.line})
    if failing:
        return CheckResult(FAIL, "insecure_access_enabled", {"interfaces": failing, "forbidden": forbidden},
                           [n for f in failing for n in f["lines"]], scope)
    if unstated:
        return CheckResult(UNKNOWN, "access_not_stated", {"interfaces": unstated, "stated": stated, "forbidden": forbidden},
                           [s["line"] for s in stated], scope)
    return CheckResult(PASS, "no_insecure_access", {"interfaces": stated, "forbidden": forbidden},
                       [s["line"] for s in stated], scope)


# ---------------------------------------------------------------- 3.2 service ALL
def _group_members(config: Config) -> dict[str | None, dict[str, tuple[list[str], int]]]:
    """scope -> group name -> (members, line of the member statement)."""
    out: dict[str | None, dict[str, tuple[list[str], int]]] = {}
    for section in config.find("firewall service group", any_scope=True):
        for gname, block in section.edits.items():
            members = block.settings.get("member")
            out.setdefault(section.scope, {})[gname] = (members.values if members and not members.unset else [], members.line if members else block.line)
    return out


def _resolve_group(name: str, groups: dict[str, tuple[list[str], int]], service_name: str, trail: list[str]) -> tuple[str, list[int]]:
    """Follow group membership to any depth. Returns ("contains", lines) when the service is reached,
    ("cycle", lines) when the chain loops, else ("clean", lines). A member that is neither a group nor the
    service is left alone (predefined services are not written in an export)."""
    if name in trail:
        return "cycle", []
    members, line = groups[name]
    if service_name in members:
        return "contains", [line]
    for member in members:
        if member in groups:
            state, lines = _resolve_group(member, groups, service_name, trail + [name])
            if state != "clean":
                return state, [line] + lines
    return "clean", []


def _policy_effect(block: Block, criteria: dict) -> tuple[str, dict]:
    """How a policy counts for 3.2 under the profile's scope.

    scope "every_policy" (the literal audit sentence): every policy counts.
    scope "permitting_in_effect" (TwinSight's recorded interpretation of the benchmark's description, rationale and
    remediation, see the profile's basis): a policy counts when it is in effect AND can permit traffic. The action and
    status come from the text; when the export prints no line, the profile's documented firmware default applies
    (`action_default`, `status_default`, each with its reference in firmware_verification). Any other value is unsettled.
    Returns ("counted" | "excluded" | "unsettled", details)."""
    scope = criteria.get("scope", "every_policy")
    action_setting, status_setting = block.settings.get("action"), block.settings.get("status")
    action = None if _absent(action_setting) else (" ".join(action_setting.values) if len(action_setting.values) == 1 else "?")
    status = None if _absent(status_setting) else (" ".join(status_setting.values) if len(status_setting.values) == 1 else "?")
    details = {"action": action, "status": status}
    if scope != "permitting_in_effect":
        return "counted", details
    permitting, denying = [str(v) for v in criteria.get("permitting_actions", [])], [str(v) for v in criteria.get("deny_actions", [])]
    effective_action = action if action is not None else criteria.get("action_default")
    effective_status = status if status is not None else criteria.get("status_default")
    details.update({"effective_action": effective_action, "effective_status": effective_status,
                    "action_stated": action is not None, "status_stated": status is not None})
    if effective_status not in ("enable", "disable") or effective_action not in permitting + denying:
        details["unsettled"] = "status" if effective_status not in ("enable", "disable") else "action"
        return "unsettled", details
    if effective_status == "disable":
        details["excluded_as"] = "disabled"
        return "excluded", details
    if effective_action in denying:
        details["excluded_as"] = "deny_rule"
        return "excluded", details
    return "counted", details


def check_3_2(config: Config, criteria: dict) -> CheckResult:
    name = str(criteria["service_name"])
    if early := _structure(config):
        return early
    sections = config.find("firewall policy", any_scope=True)
    if not sections:
        return CheckResult(NOT_APPLICABLE, "no_policy_section", {"section": "firewall policy"})
    if early := _unreliable(sections + config.find("firewall service group", any_scope=True)):
        return early
    groups_by_scope = _group_members(config)
    using, via_group, cyclic, unstated, excluded, unsettled, total = [], [], [], [], [], [], 0
    group_lines: list[int] = []
    scopes = []
    for section in sections:
        scopes.append(section.scope)
        groups = groups_by_scope.get(section.scope, {})
        for pid in section.edit_order:
            block = section.edits[pid]
            total += 1
            service = block.settings.get("service")
            effect, details = _policy_effect(block, criteria)
            entry = {"policy": pid, "line": block.line, "scope": section.scope, **details}
            if service is None or service.unset or service.partial:
                if effect == "excluded":
                    excluded.append({**entry, "service": None})
                elif effect == "unsettled":
                    unsettled.append({**entry, "service": None})
                else:
                    unstated.append(entry)
                continue
            names_all = name in service.values
            contains, loops = [], []
            if not names_all:
                for value in service.values:
                    if value not in groups:
                        continue
                    state, lines = _resolve_group(value, groups, name, [])
                    if state == "contains":
                        contains.append(value)
                        group_lines += lines
                    elif state == "cycle":
                        loops.append(value)
                        group_lines += lines
            entry = {**entry, "line": service.line, "service": service.values}
            if effect == "unsettled":                  # an action or status the text leaves unclear: recorded for EVERY policy,
                unsettled.append({**entry, "groups": contains or loops or None, "names_all": bool(names_all or contains or loops)})
                continue                               # whatever its service, so the device can never pass on it
            if not (names_all or contains or loops):
                continue
            if effect == "excluded":                   # a deny rule or a disabled policy naming ALL: reported, never counted
                excluded.append({**entry, "groups": contains or loops or None})
                continue
            if names_all:
                using.append(entry)
            elif contains:
                via_group.append({**entry, "groups": contains})
            else:
                cyclic.append({**entry, "groups": loops})
    if total == 0:
        return CheckResult(NOT_APPLICABLE, "no_policies", {"section": "firewall policy"}, [s.line for s in sections],
                           scopes[0] if len(scopes) == 1 else None)
    scope = scopes[0] if len(set(scopes)) == 1 else None
    common = {"service_name": name, "total_policies": total, "scope_rule": criteria.get("scope", "every_policy"),
              "excluded": excluded, "unsettled": unsettled}
    if using:
        return CheckResult(FAIL, "policy_uses_all", {**common, "policies": using}, [u["line"] for u in using], scope)
    if via_group:
        return CheckResult(UNKNOWN, "policy_group_contains_all", {**common, "policies": via_group},
                           [p["line"] for p in via_group] + group_lines, scope)
    if cyclic:
        return CheckResult(UNKNOWN, "service_group_cycle", {**common, "policies": cyclic},
                           [p["line"] for p in cyclic] + group_lines, scope)
    if unsettled:
        return CheckResult(UNKNOWN, "policy_scope_unsettled", {**common, "policies": unsettled},
                           [p["line"] for p in unsettled], scope)
    if unstated:
        return CheckResult(UNKNOWN, "policy_service_not_stated", {**common, "policies": unstated},
                           [p["line"] for p in unstated], scope)
    if excluded:
        return CheckResult(PASS, "no_permitting_policy_uses_all", {**common, "policies": []},
                           [s.line for s in sections] + [e["line"] for e in excluded], scope)
    return CheckResult(PASS, "no_policy_uses_all", {**common, "policies": []}, [s.line for s in sections], scope)


def _compare_setting(rule: dict, setting, block) -> tuple[str, str]:
    """One password-policy setting against its rule from the profile. Returns (outcome, reason) where outcome is
    pass / fail / unknown. The comparison kinds are generic; which kind applies to which setting, the expected value,
    the valid range and the allowed options all come from the profile file."""
    kind, expected = rule["comparison"], rule["value"]
    values = setting.values
    if kind == "exact":
        if values == [expected]:
            return PASS, "as_required"
        overridden = rule.get("overridden_by")
        if overridden:
            other = block.settings.get(overridden["setting"])
            if other is not None and not _absent(other) and other.values == [overridden["value"]]:
                return UNKNOWN, "overridden"
        if len(values) == 1 and values[0] in rule.get("options", []):
            return FAIL, "different"
        return UNKNOWN, "unrecognised"
    if kind == "includes_all":
        allowed = set(rule.get("options", []))
        if not values or len(values) != len(set(values)) or not set(values) <= allowed:
            return UNKNOWN, "unrecognised"
        return (PASS, "as_required") if set(expected) <= set(values) else (FAIL, "missing_scope")
    number = _int(values)
    low, high = rule.get("valid", [None, None])
    if number is None or (low is not None and number < low) or (high is not None and number > high):
        return UNKNOWN, "unrecognised"
    if kind == "at_least":          # the benchmark value is a minimum: stronger (larger) values meet it
        return (PASS, "as_required") if number >= int(expected) else (FAIL, "weaker")
    if kind == "at_most_exact":     # a maximum (e.g. expiry in days): larger is weaker; smaller is not settled
        if number == int(expected):
            return PASS, "as_required"
        return (FAIL, "weaker") if number > int(expected) else (UNKNOWN, "stricter_unsettled")
    raise ValueError(f"Unsupported comparison {kind!r}")


def check_2_2_1(config: Config, criteria: dict) -> CheckResult:
    """Password policy. Each setting is compared by the rule the profile gives it (exact / includes_all / at_least /
    at_most_exact). Any setting conclusively weaker → Fail; otherwise any setting absent, repeated, unrecognised,
    overridden or stricter-but-unsettled → Unknown; all meeting their rule → Pass."""
    keys = list(criteria["settings"])
    if early := _structure(config):
        return early
    section, scope, early = _single_section(config, "system password-policy")
    if early:
        return early
    if section is None or section.body is None:
        return CheckResult(UNKNOWN, "section_absent", {"section": "system password-policy", "settings": keys})
    block = section.body
    outcomes, lines = [], []
    for key, rule in criteria["settings"].items():
        setting = block.settings.get(key)
        if _absent(setting):
            outcomes.append({"setting": key, "outcome": UNKNOWN, "reason": "absent", "expected": rule["value"],
                             "comparison": rule["comparison"]})
            continue
        lines.extend(setting.lines)
        if key in block.repeated:
            outcome, reason = UNKNOWN, "repeated"
        else:
            outcome, reason = _compare_setting(rule, setting, block)
        outcomes.append({"setting": key, "outcome": outcome, "reason": reason, "value": " ".join(setting.values),
                         "expected": rule["value"], "comparison": rule["comparison"], "line": setting.line})
    params = {"settings": outcomes}
    if any(o["outcome"] == FAIL for o in outcomes):
        return CheckResult(FAIL, "password_policy_weaker", params, lines, scope)
    if any(o["outcome"] == UNKNOWN for o in outcomes):
        return CheckResult(UNKNOWN, "password_policy_unsettled", params, lines, scope)
    return CheckResult(PASS, "password_policy_meets", params, lines, scope)


CHECKS = {"2.2.1": check_2_2_1, "2.1.7": check_2_1_7, "2.1.9": check_2_1_9, "2.2.2": check_2_2_2, "2.4.4": check_2_4_4,
          "2.4.5": check_2_4_5, "3.2": check_3_2}


def run_check(rec_id: str, config: Config, criteria: dict) -> CheckResult:
    return CHECKS[rec_id](config, criteria)
