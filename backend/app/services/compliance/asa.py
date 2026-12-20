"""Explicit ASA management settings only; no default or live-state inference."""
from __future__ import annotations

import re
from app.services.compliance.checks import CheckResult

SUPPORTED_CHECKS = ("1.1.4", "1.4.1.1", "1.6.2", "1.6.4", "1.8.1", "1.8.2", "1.10.1", "1.10.6")


def run_check(rec_id: str, text: str, criteria: dict) -> CheckResult:
    command = criteria["command"]
    lines = text.splitlines()
    # A multi-context export cannot be flattened into one device's effective settings.
    if any(re.match(r"^(?:mode multiple|context\s|changeto\s)", line.strip()) for line in lines):
        return CheckResult("unknown", "asa_context_unsupported", scope="device")
    matches = []
    for number, line in enumerate(lines, 1):
        if line != line.lstrip() or line.startswith(("!", ":")):
            continue
        tokens = line.split()
        negative = tokens[:1] == ["no"]
        body = tokens[1:] if negative else tokens
        prefix = command.split()
        if body[:len(prefix)] == prefix:
            matches.append((number, negative, body[len(prefix):]))
    evidence = [m[0] for m in matches]
    params = {"command": command, "expected": criteria["description"]}
    if not matches:
        return CheckResult("unknown", "asa_setting_absent", params, [], "device")
    if len(matches) != 1:
        return CheckResult("unknown", "asa_setting_ambiguous", params, evidence, "device")
    _, negative, value = matches[0]
    kind = criteria["kind"]
    if kind == "toggle":
        if value:
            return CheckResult("unknown", "asa_setting_unrecognised", params, evidence, "device")
        passed = negative == criteria.get("negative", False)
    elif kind == "number":
        if negative:
            return CheckResult("unknown", "asa_setting_unrecognised", params, evidence, "device")
        if len(value) != 1 or not value[0].isdigit() or not criteria["valid_min"] <= int(value[0]) <= criteria["valid_max"]:
            return CheckResult("unknown", "asa_setting_unrecognised", params, evidence, "device")
        number = int(value[0])
        passed = criteria["min"] <= number <= criteria["max"]
        params["observed"] = number
    else:
        raise ValueError(f"Unsupported ASA criterion {kind}")
    return CheckResult("pass" if passed else "fail", "asa_setting_matches" if passed else "asa_setting_differs",
                       params, evidence, "device")
