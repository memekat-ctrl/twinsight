"""When Batfish answers without a table, keep its reason and never count it as a pass."""
import pytest

from app.services.batfish_gateway import BatfishQueryError, answer_message
from app.services.requirements_check import build_scope_hosts, check_requirement
from tests.fakes import ScriptedBatfish, firewall_trace

ASSETS = [{"id": "db-s", "display_name": "DB-S", "batfish_node": "db-s", "ip": "10.10.40.10"},
          {"id": "app-s", "display_name": "APP-S", "batfish_node": "app-s", "ip": "10.10.30.10"},
          {"id": "ext-pc", "display_name": "EXT-PC", "batfish_node": "ext-pc", "ip": "203.0.113.10"}]
SCOPES = {"app-s": {"asset_id": "app-s"}, "db-s": {"asset_id": "db-s"},
          "external": {"prefix": "203.0.113.0/24"}}
REQ_15 = {"sources": ["app-s", "db-s"], "destinations": ["external"], "ip_protocols": ["TCP"],
          "destination_ports": [443], "expected": "deny"}


def test_answer_message_reads_batfish_explanation():
    answer = {"answerElements": [{"class": "StringAnswerElement", "answer": "No matching source locations"}]}
    assert answer_message(answer) == "No matching source locations"


def rule(src, dst, start, protocol, port):
    if start == "db-s":
        raise BatfishQueryError("reachability", "No matching source locations", {"start": start})
    return [firewall_trace("DENIED_OUT")]


@pytest.mark.parametrize("expected", ["deny", "allow"])
def test_query_that_cannot_run_is_unknown_never_pass(expected):
    hosts = build_scope_hosts(SCOPES, ASSETS, [])
    result = check_requirement(ScriptedBatfish(rule), dict(REQ_15, expected=expected), hosts)
    assert result["status"] in ("unknown", "fail") and result["status"] != "pass"
    if expected == "deny":
        assert result["status"] == "unknown"
    [db_flow] = [f for f in result["flows"] if f["start"] == "db-s"]
    assert db_flow["query_error"] == "No matching source locations" and db_flow["dispositions"] == []
    assert any("DB-S → EXT-PC TCP/443 (start db-s): No matching source locations" in n for n in result["notes"])


def test_other_flows_are_still_tested():
    hosts = build_scope_hosts(SCOPES, ASSETS, [])
    result = check_requirement(ScriptedBatfish(rule), REQ_15, hosts)
    [app_flow] = [f for f in result["flows"] if f["start"] == "app-s"]
    assert app_flow["dispositions"] == ["DENIED_OUT"] and app_flow["query_error"] is None
