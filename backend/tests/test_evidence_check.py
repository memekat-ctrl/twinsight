"""Recorded evidence: missing or duplicate means unknown; recorded states are never over-claimed."""
from app.services.evidence_check import check_interfaces, check_services, evidence_findings

SVC = {"id": "SVC-01", "asset_id": "web-s", "service": "web", "protocol": "TCP", "port": 443,
       "expected_state": "running", "expected_listening": True}
IF = {"id": "IF-05", "asset_id": "sw2", "interface": "GigabitEthernet0/2",
      "expected_admin_state": "up", "expected_oper_state": "up"}
RUNNING = {"asset_id": "web-s", "service": "web", "state": "running", "listening": True, "protocol": "TCP",
           "port": 443, "observed_at": "2026-10-14T09:00:00+03:00", "source": "fixture"}
STOPPED = dict(RUNNING, state="stopped", listening=False)
UP = {"asset_id": "sw2", "interface": "GigabitEthernet0/2", "admin_state": "up", "oper_state": "up",
      "observed_at": "2026-10-14T09:00:00+03:00", "source": "fixture"}
SCOPES = {"web-s": {"asset_id": "web-s"}, "it": {"prefix": "10.10.10.0/24"}}
ACCESS = [{"id": "REQ-02", "sources": ["it"], "destinations": ["web-s"], "ip_protocols": ["TCP"],
           "destination_ports": [443], "expected": "allow"},
          {"id": "REQ-10", "sources": ["it"], "destinations": ["web-s"], "ip_protocols": ["TCP"],
           "destination_ports": [22], "expected": "deny"}]
ASSETS = {"web-s": {"display_name": "WEB-S", "batfish_node": "web-s"},
          "sw2": {"display_name": "SW2", "batfish_node": "sw2"}}


def test_running_and_listening_passes():
    assert check_services([SVC], [RUNNING])["SVC-01"]["status"] == "pass"


def test_stopped_fails_with_reasons():
    result = check_services([SVC], [STOPPED])["SVC-01"]
    assert result["status"] == "fail" and result["problems"] == ["recorded as stopped", "not listening"]


def test_missing_or_duplicate_records_are_unknown():
    assert check_services([SVC], [])["SVC-01"]["status"] == "unknown"
    assert check_services([SVC], [RUNNING, RUNNING])["SVC-01"]["status"] == "unknown"
    assert check_interfaces([IF], [])["IF-05"]["status"] == "unknown"


def test_wrong_port_is_reported():
    assert check_services([SVC], [dict(RUNNING, port=8080)])["SVC-01"]["problems"] == ["recorded on TCP/8080"]


def test_interface_recorded_down_fails():
    result = check_interfaces([IF], [dict(UP, oper_state="down")])["IF-05"]
    assert result["status"] == "fail" and result["problems"] == ["oper_state recorded down"]


def test_service_finding_says_network_is_fine_when_paths_pass():
    services = check_services([SVC], [STOPPED])
    [f] = evidence_findings([SVC], services, [], {}, ACCESS, {"REQ-02": {"status": "pass"}, "REQ-10": {"status": "pass"}},
                            SCOPES, ASSETS)
    assert f["type"] == "service_stopped"
    assert "pass (REQ-02), so this is a service problem, not a network problem" in f["summary"]
    assert "REQ-10" not in f["summary"]  # a deny requirement is not a path to the service


def test_service_and_network_failures_are_reported_together():
    services = check_services([SVC], [STOPPED])
    [f] = evidence_findings([SVC], services, [], {}, ACCESS, {"REQ-02": {"status": "fail"}}, SCOPES, ASSETS)
    assert "network path also fails (REQ-02)" in f["summary"] and "fixing one will not restore access" in f["summary"]


def test_interface_finding_does_not_guess_a_cause():
    interfaces = check_interfaces([IF], [dict(UP, oper_state="down")])
    [f] = evidence_findings([], {}, [IF], interfaces, [], {}, {}, ASSETS)
    assert f["type"] == "interface_recorded_down" and "its cause is not inferred" in f["summary"]
    assert "cable" not in f["summary"].lower()
