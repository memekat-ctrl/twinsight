"""Plain wording for compliance results, rendered from stored reason codes and parameters.

Result rows store only codes, parameters and line numbers; the sentences live here, in TwinSight's own
words. Nothing below quotes the benchmark's audit or remediation text. Corrections name the FortiOS
command in general terms; they are suggestions about the uploaded configuration, not instructions
that anything has been or should be deployed.
"""
from __future__ import annotations

VERDICT_LABELS = {"pass": "Pass", "fail": "Fail", "unknown": "Unknown", "not_applicable": "Not applicable",
                  "not_assessed": "Not assessed", "assessed": "Assessed"}

SCOPE_NOTE = ("This describes the uploaded configuration text of the selected twin version. It is not the device's "
              "live (effective) settings, and no command was run on any device.")


def _names(items) -> str:
    return ", ".join(str(i) for i in items)


def _ifaces(entries) -> str:
    return ", ".join(e["interface"] for e in entries)


PW_REASONS = {
    "as_required": "meets it", "absent": "not stated", "repeated": "stated more than once", "unrecognised": "value not recognised",
    "different": "different value", "missing_scope": "does not include every required scope", "weaker": "weaker",
    "stricter_unsettled": "stricter than the recommended value, which the benchmark does not settle",
    "overridden": "overridden by change-4-characters",
}


def _pw_list(p: dict, outcomes: set[str]) -> str:
    out = []
    for s in p.get("settings", []):
        if s.get("outcome") not in outcomes:
            continue
        expected = s.get("expected")
        expected = " ".join(expected) if isinstance(expected, list) else expected
        shown = f"{s['setting']} {s['value']}" if s.get("value") is not None else s["setting"]
        out.append(f"{shown} ({PW_REASONS.get(s.get('reason'), s.get('reason'))}; recommended {expected})")
    return "; ".join(out)


def _policies(entries) -> str:
    return ", ".join(f"policy {e['policy']}" + (f" ({e['action']})" if e.get("action") else "") for e in entries)


def _excluded_note(p: dict) -> str:
    """Deny rules and disabled policies that name ALL: reported apart, never counted, never a Pass of their own."""
    rows = p.get("excluded") or []
    if not rows:
        return ""
    def why(e: dict) -> str:
        if e.get("excluded_as") == "disabled":
            return "disabled, not in effect" + ("" if e.get("status_stated") else " (status by documented default)")
        if e.get("action_stated"):
            return "deny rule"
        return "deny rule: no action line, which FortiOS treats as deny (documented default)"
    listed = "; ".join(f"policy {e['policy']} — {why(e)}" for e in rows)
    return (f" Not counted, reported separately: {listed}. These permit no traffic; they are excluded from this check, "
            "not passed by it.")


def _unsettled_note(p: dict) -> str:
    rows = p.get("unsettled") or []
    if not rows:
        return ""
    return f" Unsettled (action or status unclear in the text): {_policies(rows)}."


def reason_text(code: str, p: dict) -> str:
    match code:
        # device scope
        case "endpoint_standin":
            return ("This asset is an endpoint stand-in (a host described by a placeholder configuration), not a managed "
                    "network device. It is outside the scope of this profile.")
        case "no_vendor_information":
            return ("Neither the configuration text nor the asset entry says what software this device runs, so no "
                    "assessment profile applies.")
        case "vendor_not_covered":
            return f"This device’s software is outside the selected profile ({p.get('profile_vendor', 'FortiOS')})."
        case "vendor_conflict":
            return f"The software information for this device is contradictory: {p.get('detail', '')}."
        case "version_unknown":
            return ("No software version is available for this device: there is no configuration header line and no "
                    "declared software version in the package. The profile needs a version before it can be applied.")
        case "version_conflict":
            return f"The version information is contradictory ({p.get('detail', '')}), so the profile was not applied."
        case "version_not_covered":
            return (f"{p.get('software_label', 'FortiOS')} {p.get('version')} is outside the versions this profile covers "
                    f"({p.get('min_version')} up to, but not including, {p.get('max_version_exclusive')}).")
        case "version_unreadable":
            return f"The version value {p.get('version')!r} could not be compared with the profile's range."
        case "product_not_covered":
            return (f"The package declares the product {p.get('product')!r}; this profile covers FortiOS (FortiGate) only, "
                    "so it was not applied even though the configuration syntax looks similar.")
        case "config_unreadable":
            return f"The configuration file could not be read: {p.get('detail', '')}."
        case "assessed":
            src = p.get("version_status")
            how = {"observed": "read from the configuration header", "declared": "declared in the package's asset entry",
                   "agree": "read from the configuration header and matching the package's declaration"}.get(src, src)
            return f"Assessed as {p.get('software_label', 'FortiOS')} {p.get('version')} ({how})."
        case "asa_context_unsupported":
            return "This export includes multiple security contexts; these checks need a single-context export."
        case "asa_setting_absent":
            return (f"{p['command']} is not stated in the uploaded configuration, so there is no evidence either way and no default "
                    "is inferred. Evidence that would settle it: a 'show running-config all' capture of this unit in which the "
                    "command appears (on this release, a setting left at its default may print no line at all, in which case it "
                    "stays Unknown until the device states it).")
        case "asa_setting_ambiguous":
            return f"{p['command']} appears more than once; its effective value is not determined."
        case "asa_setting_unrecognised":
            return f"The supplied form of {p['command']} is not supported by this check."
        case "asa_setting_matches":
            return f"The uploaded configuration meets this criterion: {p['expected']}."
        case "asa_setting_differs":
            return f"The uploaded configuration does not meet this criterion: {p['expected']}."
        case "password_policy_meets":
            return "Every assessed password-policy setting is stated and meets its criterion: " + _pw_list(p, {"pass"}) + "."
        case "password_policy_weaker":
            return ("The password policy is weaker than the recommendation: " + _pw_list(p, {"fail"}) + "."
                    + (" Not settled: " + _pw_list(p, {"unknown"}) + "." if _pw_list(p, {"unknown"}) else ""))
        case "password_policy_unsettled":
            return ("No assessed setting is weaker, but these are not settled: " + _pw_list(p, {"unknown"}) + "."
                    + (" Meeting the criterion: " + _pw_list(p, {"pass"}) + "." if _pw_list(p, {"pass"}) else ""))
        # checks
        case "config_structure_unreliable":
            first = p.get("problems", [{}])[0]
            return (f"The uploaded configuration text could not be read reliably: {p.get('count')} structural problem(s), "
                    f"first at line {first.get('line')} ({first.get('problem')}). Nothing after such a problem can be "
                    "attributed to a section with confidence, so no verdict is given.")
        case "section_unreliable":
            first = p.get("problems", [{}])[0]
            return (f"'config {p.get('section')}' contains {p.get('count')} line(s) the check cannot interpret, first at line "
                    f"{first.get('line')} ({first.get('problem')}: {first.get('text')}). Its settings are not judged.")
        case "service_group_cycle":
            return (f"{_policies(p.get('policies', []))} reference service groups whose membership loops back on itself, "
                    f"so whether they include {p.get('service_name')} cannot be resolved.")
        case "section_absent":
            return (f"The uploaded configuration has no 'config {p.get('section')}' section, so "
                    f"{_names(p.get('settings', []))} is not stated. A value that is not in the text is not assumed.")
        case "section_repeated":
            return f"'config {p.get('section')}' appears more than once in the same scope; the text is ambiguous."
        case "setting_absent":
            return (f"{_names(p.get('settings', []))} is not stated in 'config {p.get('section')}'. The uploaded text is "
                    "not known to be a complete export, so the effective value is unknown.")
        case "value_unrecognised":
            return f"{p.get('setting')} has the value {p.get('value')!r}, which the check does not recognise."
        case "value_as_required":
            return f"{_names(p.get('settings', []))} set to {p.get('required')}."
        case "value_not_required":
            bad = ", ".join(f"{s['setting']} is {s['value']}" for s in p.get("settings", []))
            return f"{bad}; the recommendation expects {p.get('required')}."
        case "lockout_as_required":
            return f"Lockout threshold {p['threshold']} and duration {p['duration']} seconds match the recommended values."
        case "lockout_weaker":
            return (f"Lockout threshold {p['threshold']} and duration {p['duration']} seconds are weaker than the "
                    f"recommended {p['required_threshold']} attempts and {p['required_duration']} seconds.")
        case "lockout_stricter":
            return (f"Lockout threshold {p['threshold']} and duration {p['duration']} seconds are stricter than the "
                    f"recommended {p['required_threshold']} and {p['required_duration']}. The benchmark states exact "
                    "values; whether stricter settings count as compliant is an organisation decision that has not been made.")
        case "timeout_as_remediation":
            return f"Administrative idle timeout is {p['minutes']} minutes, the recommended value."
        case "timeout_above_flagged":
            return (f"Administrative idle timeout is {p['minutes']} minutes, above the {p['flagged_above_minutes']} minutes "
                    "the benchmark flags.")
        case "timeout_stricter":
            return (f"Administrative idle timeout is {p['minutes']} minutes, shorter than the recommended "
                    f"{p['remediation_minutes']}. Whether a shorter timeout counts as compliant has not been decided.")
        case "timeout_in_undefined_band":
            return (f"Administrative idle timeout is {p['minutes']} minutes: above the recommended "
                    f"{p['remediation_minutes']} but not above the {p['flagged_above_minutes']} the benchmark flags. "
                    "The benchmark does not state a boundary for this band; the organisation has not chosen one.")
        case "insecure_access_enabled":
            found = "; ".join(f"{e['interface']} allows {_names(e['found'])}" for e in p.get("interfaces", []))
            return f"Unencrypted administrative access is enabled: {found}."
        case "access_not_stated":
            partial = [e["interface"] for e in p.get("interfaces", []) if e.get("partial")]
            extra = (f" For {_names(partial)} the text only appends to or removes from a list it never sets." if partial else "")
            return (f"No interface enables {_names(p.get('forbidden', []))}, but {len(p.get('interfaces', []))} "
                    f"interface(s) have no complete administrative-access statement in the uploaded text ({_ifaces(p.get('interfaces', []))})."
                    f"{extra} Because the text is not known to be a complete export, their access is unknown.")
        case "no_insecure_access":
            return f"Every interface states its administrative access and none enables {_names(p.get('forbidden', []))}."
        case "no_interfaces":
            return "The interface section lists no interfaces."
        case "no_policy_section":
            return "The uploaded configuration has no firewall policy section."
        case "no_policies":
            return "The firewall policy section contains no policies."
        case "policy_uses_all":
            entries = p.get("policies", [])
            head = (f"{len(entries)} of {p.get('total_policies')} policies use the service {p.get('service_name')}: "
                    f"{_policies(entries)}.")
            if p.get("scope_rule") == "permitting_in_effect":
                return (head + " Counted: enabled policies that can permit traffic (TwinSight's recorded interpretation of the "
                        "recommendation's description, rationale and remediation)." + _excluded_note(p) + _unsettled_note(p))
            # literal scope: every policy counts; say when the failing policy permits nothing (deny stated, deny by documented
            # default because the export prints no action line, or disabled) — a benchmark deviation, not permissive access.
            stated_deny = [e for e in entries if str(e.get("action") or "").lower() == "deny"]
            implied_deny = [e for e in entries if not e.get("action")]
            disabled = [e for e in entries if str(e.get("status") or "").lower() == "disable"]
            parts = []
            if stated_deny:
                parts.append(f"{_policies(stated_deny)} {'is a deny rule' if len(stated_deny) == 1 else 'are deny rules'}")
            if implied_deny:
                parts.append(f"{_policies(implied_deny)} {'states' if len(implied_deny) == 1 else 'state'} no action line, which "
                             "FortiOS treats as deny (documented default), so "
                             f"{'it is also a deny rule' if len(implied_deny) == 1 else 'they are also deny rules'}")
            if disabled:
                parts.append(f"{_policies(disabled)} {'is' if len(disabled) == 1 else 'are'} disabled and not in effect")
            note = (" " + "; ".join(parts)[0].upper() + "; ".join(parts)[1:] + ": failing this recommendation here is a deviation from the benchmark's wording, not "
                    "evidence that traffic is permitted; the benchmark asks every policy to name its services explicitly." if parts else "")
            return head + " The literal recommendation counts every policy, whatever its action or status." + note
        case "no_permitting_policy_uses_all":
            return (f"No enabled, traffic-permitting policy uses the service {p.get('service_name')} "
                    f"({p.get('total_policies')} policies in all)." + _excluded_note(p))
        case "policy_scope_unsettled":
            rows = p.get("policies", [])
            naming = [r for r in rows if r.get("names_all")]
            other = [r for r in rows if not r.get("names_all")]
            parts = []
            if naming:
                parts.append(f"{_policies(naming)} {'names' if len(naming) == 1 else 'name'} the service {p.get('service_name')} "
                             "(directly or through a group) but the uploaded text leaves the action or status unclear, so whether "
                             f"{'it counts' if len(naming) == 1 else 'they count'} is not settled")
            if other:
                parts.append(f"{_policies(other)} {'has' if len(other) == 1 else 'have'} an action or status the uploaded text leaves "
                             "unclear (an unrecognised or multi-valued line), so the set of enabled traffic-permitting policies is not "
                             "settled and this check cannot pass")
            return ". ".join(parts)[0].upper() + ". ".join(parts)[1:] + "." + _excluded_note(p)
        case "policy_group_contains_all":
            return (f"No policy names the service {p.get('service_name')} directly, but {_policies(p.get('policies', []))} "
                    f"reference a service group that contains it. The recommendation's wording does not settle this case.")
        case "policy_service_not_stated":
            return (f"{_policies(p.get('policies', []))} have no service statement in the uploaded text, so the "
                    "service they allow is unknown.")
        case "no_policy_uses_all":
            return f"None of the {p.get('total_policies')} policies uses the service {p.get('service_name')}."
    return code.replace("_", " ")


def correction_text(rec_id: str, verdict: str) -> str | None:
    """A suggested correction in TwinSight's words, only when something is to be corrected or clarified."""
    if verdict == "pass":
        return None
    if verdict == "unknown":
        return ("Make the value explicit and readable in the uploaded configuration (for example by exporting with the full "
                "configuration view, or by setting it) and upload the new package. Where the reason names an "
                "undecided interpretation, record the organisation's decision in the assessment profile.")
    match rec_id:
        case "2.1.7":
            return "Disable both automatic USB installation settings under 'config system auto-install'."
        case "2.1.9":
            return "Enable strong cryptography under 'config system global' (set strong-crypto enable)."
        case "2.2.1":
            return ("Under 'config system password-policy', enable the policy for administrator passwords and IPsec pre-shared "
                    "keys, with a minimum length of at least 8, at least one lower-case, upper-case, numeric and "
                    "non-alphanumeric character, password expiry enabled at 90 days, and password reuse disabled.")
        case "2.2.2":
            return "Set the administrator lockout threshold to 3 attempts and the lockout duration to 900 seconds under 'config system global'."
        case "2.4.4":
            return "Set the administrative idle timeout to 5 minutes under 'config system global' (set admintimeout 5)."
        case "2.4.5":
            return "Remove http and telnet from the interface's administrative access list, keeping only encrypted access (https, ssh)."
        case "3.2":
            return "Replace the service ALL in the named policies with the specific services the policy is meant to allow."
    return None
