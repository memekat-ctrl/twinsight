"""The parse gate, tested on Batfish-shaped rows (no Batfish needed)."""
from app.services.parse_gate import evaluate

SCHEDULE_WARNING = {"Filename": "configs/i-fw.cfg", "Line": 100, "Text": 'set schedule "always"',
                    "Comment": "This syntax is unrecognized"}
SCHEDULE_ISSUE = {"Type": "Parse warning", "Details": "This syntax is unrecognized", "Line_Text": 'set schedule "always"'}


def report(files=3, cables=2, warnings=(), issues=(), status="PASSED"):
    return {"fileParseStatus": [{"File_Name": f"configs/d{i}.cfg", "Status": status} for i in range(files)],
            "userProvidedLayer1Edges": [{} for _ in range(cables)],
            "parseWarning": list(warnings), "initIssues": list(issues)}


def test_clean_load_passes():
    result = evaluate(report(), 3, 2)
    assert result["gate"] == "passed" and result["problems"] == []


def test_only_the_exact_schedule_always_warning_is_tolerated():
    result = evaluate(report(warnings=[SCHEDULE_WARNING] * 11, issues=[SCHEDULE_ISSUE],
                             status="PARTIALLY_UNRECOGNIZED"), 3, 2)
    assert result["gate"] == "passed" and result["known_warnings"] == 11


def test_other_schedule_names_are_not_tolerated():
    office = dict(SCHEDULE_WARNING, Text='set schedule "office-hours"')
    assert evaluate(report(warnings=[office]), 3, 2)["gate"] == "blocked"


def test_ignored_policy_blocks():
    ignored = {"Filename": "configs/i-fw.cfg", "Line": 38, "Text": "edit 5 ...",
               "Comment": "Policy edit block ignored: srcaddr must be set"}
    undefined = {"Type": "Parse warning", "Details": "Address or addrgrp all is undefined", "Line_Text": '"all"'}
    result = evaluate(report(warnings=[ignored], issues=[undefined]), 3, 2)
    assert result["gate"] == "blocked"
    assert {p["code"] for p in result["problems"]} == {"unexpected_warning", "unexpected_issue"}


def test_unparsed_file_blocks():
    assert "file_not_parsed" in {p["code"] for p in evaluate(report(status="FAILED"), 3, 2)["problems"]}


def test_missing_cables_block():
    result = evaluate(report(cables=0), 3, 2)
    assert result["gate"] == "blocked" and result["problems"][0]["code"] == "cabling_not_read"


def test_missing_config_files_block():
    assert "config_count" in {p["code"] for p in evaluate(report(files=2), 3, 2)["problems"]}
