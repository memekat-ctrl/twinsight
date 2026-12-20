"""The parse gate: can the results of this Batfish load be trusted?

Rules (from the tested scripts and the handover):
- every config file was read: status PASSED or PARTIALLY_UNRECOGNIZED, and as many
  files as the package declared;
- the cabling was really read: Batfish's cable count equals the package's. Without
  cabling, Batfish pairs interfaces by subnet and VLAN faults can look healthy;
- the ONLY tolerated warning is the exact, known line  set schedule "always"  reported
  as unrecognised syntax. Anything else (for example "Policy edit block ignored" or an
  undefined object) blocks the run, because a policy may have been silently dropped;
- every cable BINDS: an endpoint the engine cannot resolve (unknown, ambiguous, or no declared
  names to resolve it by) or a cable between two active interfaces with no effective layer-1
  edge blocks the run (services/cabling.py). The echoed user-provided edge count alone proves
  nothing: the engine drops an unresolvable cable silently.
"""
import re
from typing import Any

ACCEPTED_FILE_STATUSES = {"PASSED", "PARTIALLY_UNRECOGNIZED"}
KNOWN_WARNING_TEXT = 'set schedule "always"'
KNOWN_WARNING_DETAIL = "syntax is unrecognized"
PARSE_QUESTIONS = ("fileParseStatus", "parseWarning", "initIssues", "userProvidedLayer1Edges")
# Management syntax the analysis knows about but did not prepare (an invalid value, an `append`, a VDOM-mode export …):
# the warning still blocks, and the message says what kind of line it is instead of implying a broken configuration.
MANAGEMENT_SYNTAX = re.compile(r"^(?:(?:set|unset|append|unselect|select|clear)\s+(?:allowaccess|admintimeout|admin-lockout-\w+|strong-crypto)\b"
                               r"|config system auto-install\b|set auto-install-\w+\b)")
MANAGEMENT_HINT = (" — administrative-access or system-hardening syntax that the network analysis does not handle in this "
                   "form; it stays in the uploaded configuration and is assessed by the Compliance page, not by the forwarding model.")
# Interface metadata and policy logging/identity flags the preparation knows (version 3) but did not prepare here (an
# unlisted value, a repeated key, an `append` …). Same rule: the warning still blocks; only the wording differs.
METADATA_SYNTAX = re.compile(r"^(?:set|unset|append|unselect|select|clear)\s+(?:role|mode|stp|fsso|logtraffic)\b")
METADATA_HINT = (" — interface metadata or policy logging/identity syntax that the forwarding model does not read in this form; "
                 "it stays in the uploaded configuration and does not change what the policies permit.")


def is_known_warning(text: Any, detail: Any) -> bool:
    return str(text or "").strip() == KNOWN_WARNING_TEXT and KNOWN_WARNING_DETAIL in str(detail or "").lower()


def _hint(text: str) -> str:
    if MANAGEMENT_SYNTAX.match(text):
        return MANAGEMENT_HINT
    if METADATA_SYNTAX.match(text):
        return METADATA_HINT
    return ""


# FLOW: The second gate, after the engine has loaded the configurations (called from analysis.execute_run). If a
# file or a cable was not fully understood the run is blocked and no requirement is tested: a silently dropped
# policy would otherwise make the results look healthier than the network is.
def evaluate(report: dict[str, list[dict]], expected_configs: int, expected_cables: int,
             cabling_problems: list[dict[str, str]] | None = None) -> dict[str, Any]:
    problems: list[dict[str, str]] = []
    statuses = report.get("fileParseStatus", [])
    cables = report.get("userProvidedLayer1Edges", [])

    if len(statuses) != expected_configs:
        problems.append({"code": "config_count",
                         "message": f"The analysis read {len(statuses)} config files; the package has {expected_configs}."})
    for row in statuses:
        status = str(row.get("Status", ""))
        if status not in ACCEPTED_FILE_STATUSES:
            problems.append({"code": "file_not_parsed",
                             "message": f"{row.get('File_Name', '?')} was not parsed (status {status})."})
    if len(cables) != expected_cables:
        problems.append({"code": "cabling_not_read",
                         "message": f"The analysis read {len(cables)} cables; the package has {expected_cables}. "
                                    "Without the cabling, VLAN faults can look healthy."})
    known = 0
    for row in report.get("parseWarning", []):
        if is_known_warning(row.get("Text"), row.get("Comment")):
            known += 1
        else:
            hint = _hint(str(row.get("Text", "")).strip())
            problems.append({"code": "unexpected_warning",
                             "message": f"{row.get('Filename', '?')} line {row.get('Line', '?')}: "
                                        f"{str(row.get('Text', ''))[:200]} ({str(row.get('Comment', ''))[:200]}){hint}"})
    for row in report.get("initIssues", []):
        if not is_known_warning(row.get("Line_Text"), row.get("Details")):
            problems.append({"code": "unexpected_issue",
                             "message": f"{str(row.get('Type', 'Issue'))}: {str(row.get('Details', ''))[:200]} "
                                        f"({str(row.get('Line_Text', ''))[:200]})"})
    problems.extend(cabling_problems or [])
    return {
        "gate": "blocked" if problems else "passed",
        "files_read": len(statuses),
        "cables_read": len(cables),
        "known_warnings": known,
        "problems": problems,
    }
