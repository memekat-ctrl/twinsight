"""Scopes become concrete test traffic; results never claim more than was tested."""
import json
from pathlib import Path

import pytest

from app.services.requirements_check import build_scope_hosts, check_requirement, probes
from tests.fakes import ScriptedBatfish, firewall_trace

BASELINE = Path(__file__).resolve().parents[2] / "TwinSight_Baseline_01" / "package"

ASSETS = [
    {"id": "it-pc", "display_name": "IT-PC", "batfish_node": "it-pc", "ip": "10.10.10.10"},
    {"id": "hr-pc", "display_name": "HR-PC", "batfish_node": "hr-pc", "ip": "10.10.20.10"},
    {"id": "app-s", "display_name": "APP-S", "batfish_node": "app-s", "ip": "10.10.30.10"},
    {"id": "i-fw", "display_name": "I-FW", "batfish_node": "i-fw"},
]
SCOPES = {
    "it": {"prefix": "10.10.10.0/24"}, "hr": {"prefix": "10.10.20.0/24"},
    "other_it": {"prefix": "10.10.10.0/24", "exclude_ips": ["10.10.10.10"]},
    "app-s": {"asset_id": "app-s", "prefix": "10.10.30.10/32"},
    "lab": {"prefix": "10.99.0.0/24"},
}
INTERFACES = [{"Interface": "i-fw[vlan10]", "Primary_Address": "10.10.10.1/24"},
              {"Interface": "it-pc[GigabitEthernet0/0]", "Primary_Address": "10.10.10.10/24"},
              {"Interface": "i-fw[port1]", "Primary_Address": None}]


def hosts():
    return build_scope_hosts(SCOPES, ASSETS, INTERFACES)


def test_host_scope_is_exact_and_starts_at_its_own_node():
    h = hosts()["app-s"]
    assert h["exact"] and [(x.ip, x.start) for x in h["hosts"]] == [("10.10.30.10", "app-s")]


def test_network_scope_uses_modelled_hosts_as_a_sample():
    h = hosts()["it"]
    assert not h["exact"] and [x.ip for x in h["hosts"]] == ["10.10.10.10"]


def test_excluded_network_uses_addresses_injected_at_the_gateway():
    h = hosts()["other_it"]
    ips = [x.ip for x in h["hosts"]]
    assert all(x.start == "@enter(i-fw[vlan10])" for x in h["hosts"])  # never the endpoint's own interface
    assert len(ips) == 3 and "10.10.10.10" not in ips and "10.10.10.1" not in ips


def test_scope_with_nothing_to_test_is_unknown_not_pass():
    result = check_requirement(ScriptedBatfish(lambda *a: []),
                               {"sources": ["lab"], "destinations": ["app-s"], "ip_protocols": ["TCP"],
                                "destination_ports": [22], "expected": "deny"}, hosts())
    assert result["status"] == "unknown" and result["coverage"] == "not_tested"


def test_any_uses_the_tested_probe_set_and_is_labelled_sample():
    pairs, sampled = probes({"ip_protocols": "any", "destination_ports": "any"})
    assert sampled and pairs == [("TCP", 22), ("TCP", 443), ("TCP", 1433), ("UDP", 53), ("ICMP", None)]
    pairs, sampled = probes({"ip_protocols": ["TCP"], "destination_ports": [443]})
    assert not sampled and pairs == [("TCP", 443)]


def test_allow_passes_only_when_every_flow_is_accepted():
    bf = ScriptedBatfish(lambda *a: [firewall_trace("ACCEPTED", action="PERMITTED")])
    req = {"sources": ["it"], "destinations": ["app-s"], "ip_protocols": ["TCP"], "destination_ports": [22],
           "expected": "allow"}
    result = check_requirement(bf, req, hosts())
    assert result["status"] == "pass" and result["coverage"] == "sample"
    mixed = ScriptedBatfish(lambda *a: [firewall_trace("ACCEPTED", action="PERMITTED"), firewall_trace("DENIED_OUT")])
    assert check_requirement(mixed, req, hosts())["status"] == "fail"


def test_empty_batfish_answer_is_unknown():
    req = {"sources": ["app-s"], "destinations": ["app-s"], "ip_protocols": ["TCP"], "destination_ports": [22],
           "expected": "allow"}
    req["destinations"] = ["it"]
    assert check_requirement(ScriptedBatfish(lambda *a: []), req, hosts())["status"] == "unknown"


def test_deny_reports_whether_a_policy_or_something_else_stopped_it():
    req = {"sources": ["app-s"], "destinations": ["it"], "ip_protocols": ["TCP"], "destination_ports": [22],
           "expected": "deny"}
    by_policy = check_requirement(ScriptedBatfish(lambda *a: [firewall_trace("DENIED_OUT")]), req, hosts())
    assert by_policy["status"] == "pass" and by_policy["blocked_by_policy"] is True
    other = check_requirement(ScriptedBatfish(lambda *a: [{"disposition": "NEIGHBOR_UNREACHABLE", "hops": [],
                                                            "text": ""}]), req, hosts())
    assert other["status"] == "pass" and other["blocked_by_policy"] is False
    assert any("another reason" in n for n in other["notes"])


@pytest.mark.skipif(not BASELINE.is_dir(), reason="TwinSight_Baseline_01 not present next to backend/")
def test_real_baseline_scopes_resolve():
    assets = json.loads((BASELINE / "assets.json").read_text())["assets"]
    scopes = json.loads((BASELINE / "requirements.json").read_text())["scopes"]
    rows = [{"Interface": "i-fw[vlan10]", "Primary_Address": "10.10.10.1/24"}]
    h = build_scope_hosts(scopes, assets, rows)
    assert [x.label for x in h["external"]["hosts"]] == ["EXT-PC"]
    assert {x.start for x in h["other_it"]["hosts"]} == {"@enter(i-fw[vlan10])"}
