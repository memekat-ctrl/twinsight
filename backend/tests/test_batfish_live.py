"""Real Batfish tests. They run only on a machine where Batfish is up and the tested
baseline sits next to backend/; everywhere else they are skipped, never faked."""
import shutil
import socket
import uuid
from pathlib import Path

import pytest

from app.services import parse_gate
from app.services.batfish_gateway import PybatfishGateway
from app.services.package_check import check_package

BASELINE = Path(__file__).resolve().parents[2] / "TwinSight_Baseline_01" / "package"


def batfish_up() -> bool:
    try:
        with socket.create_connection(("localhost", 9996), timeout=1):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not (BASELINE.is_dir() and batfish_up()),
                                reason="needs a running Batfish and TwinSight_Baseline_01 next to backend/")


def run_gate(network_dir: Path, configs: int, cables: int) -> dict:
    gateway = PybatfishGateway("localhost")
    gateway.load_snapshot(f"twinsight_test_{uuid.uuid4().hex[:10]}", "original", network_dir)
    raw = {q: gateway.question(q) for q in parse_gate.PARSE_QUESTIONS}
    return parse_gate.evaluate(raw, configs, cables)


def test_real_baseline_passes_the_gate():
    summary = check_package(BASELINE)["summary"]
    gate = run_gate(BASELINE / "network", summary["configs"], summary["cables"])
    assert gate["gate"] == "passed", gate["problems"]
    assert (gate["files_read"], gate["cables_read"]) == (12, 11)


def test_real_ignored_policy_is_blocked(tmp_path):
    """A policy using undefined 'all'/'ALL' objects is silently dropped by Batfish.
    The gate must block, not report results as if the policy existed."""
    network = tmp_path / "network"
    shutil.copytree(BASELINE / "network", network)
    cfg = network / "configs" / "i-fw.cfg"
    text = cfg.read_text(encoding="utf-8")
    bad_policy = ('config firewall policy\n    edit 999\n        set name "undefined-objects"\n'
                  '        set srcintf "vlan10"\n        set dstintf "vlan20"\n        set srcaddr "all"\n'
                  '        set dstaddr "all"\n        set action accept\n        set service "ALL"\n'
                  '        set schedule "always"\n    next\n')
    assert text.count("config firewall policy\n") == 1
    cfg.write_text(text.replace("config firewall policy\n", bad_policy, 1), encoding="utf-8")
    gate = run_gate(network, 12, 11)
    assert gate["gate"] == "blocked"
    assert any("ignored" in p["message"].lower() or "undefined" in p["message"].lower() for p in gate["problems"])


# ---------------- End-to-end with real Batfish: upload -> analyse -> results -> findings ----------------
# Expected answers live here, in the tests, never in the application.
import io  # noqa: E402
import zipfile  # noqa: E402

from app.core.security import CSRF_COOKIE, CSRF_HEADER  # noqa: E402
from tests.conftest import PASSWORD  # noqa: E402

CHECKS = BASELINE.parent / "checks"


def package_zip(tmp_path: Path, scenario: str | None) -> bytes:
    """The baseline package, with its network/ replaced by a scenario's broken copy.
    A scenario whose broken copy is a whole package (S6) is used as it is."""
    pkg = tmp_path / "package"
    broken = CHECKS / scenario / "broken" if scenario else None
    if broken is not None and (broken / "manifest.json").is_file():
        shutil.copytree(broken, pkg)
    else:
        shutil.copytree(BASELINE, pkg)
        if broken is not None:
            shutil.rmtree(pkg / "network")
            shutil.copytree(broken, pkg / "network")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in pkg.rglob("*"):
            if path.is_file():
                zf.write(path, path.relative_to(tmp_path).as_posix())
    return buffer.getvalue()


def analyse(client, make_user, data: bytes) -> tuple[dict, list[dict], list[dict]]:
    make_user()
    client.post("/auth/login", json={"email": "analyst@example.com", "password": PASSWORD})
    headers = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    snapshot = client.post("/snapshots", headers=headers, files={"file": ("p.zip", data, "application/zip")}).json()
    assert snapshot["status"] == "ready", snapshot["package_check"]["issues"]
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "done", run
    return run, client.get(f"/runs/{run_id}/requirements").json(), client.get(f"/runs/{run_id}/findings").json()


def failing(requirements):
    return {r["code"] for r in requirements if r["status"] != "pass"}


def test_live_baseline_meets_every_requirement(client, make_user, tmp_path):
    _, requirements, findings = analyse(client, make_user, package_zip(tmp_path, None))
    kinds = [r["kind"] for r in requirements]
    assert (kinds.count("access"), kinds.count("service"), kinds.count("interface")) == (17, 3, 6)
    assert failing(requirements) == set(), requirements
    assert findings == []


@pytest.mark.skipif(not (CHECKS / "s2_required_access").is_dir(), reason="S2 fixture missing")
def test_live_s2_names_deny_policy_40(client, make_user, tmp_path):
    _, requirements, findings = analyse(client, make_user, package_zip(tmp_path, "s2_required_access"))
    assert failing(requirements) == {"REQ-05"}
    [f] = findings
    assert f["type"] == "policy_deny" and f["grouping_key"] == "i-fw:policy:40", f


@pytest.mark.skipif(not (CHECKS / "s3_broad_ssh").is_dir(), reason="S3 fixture missing")
def test_live_s3_names_the_widened_ssh_policy(client, make_user, tmp_path):
    _, requirements, findings = analyse(client, make_user, package_zip(tmp_path, "s3_broad_ssh"))
    assert failing(requirements) == {"REQ-17"}
    [f] = findings
    assert f["type"] == "excess_access" and f["grouping_key"] == "i-fw:policy:50", f


@pytest.mark.skipif(not (CHECKS / "s4_missing_route").is_dir(), reason="S4 fixture missing")
def test_live_s4_names_the_missing_route(client, make_user, tmp_path):
    _, requirements, findings = analyse(client, make_user, package_zip(tmp_path, "s4_missing_route"))
    assert failing(requirements) == {"REQ-04"}
    [f] = findings
    assert f["type"] == "missing_route" and f["device"] == "P-FW", f
    assert "no route to 10.10.30.0/24" in f["summary"] and "via 10.0.0.6" in f["summary"], f


@pytest.mark.skipif(not (CHECKS / "s5_missing_vlan").is_dir(), reason="S5 fixture missing")
def test_live_s5_names_the_missing_trunk_vlan(client, make_user, tmp_path):
    _, requirements, findings = analyse(client, make_user, package_zip(tmp_path, "s5_missing_vlan"))
    assert failing(requirements) == {"REQ-05"}
    [f] = findings
    assert f["type"] == "missing_vlan" and "VLAN 40 is missing" in f["summary"], f


@pytest.mark.skipif(not (CHECKS / "s6_service_stopped").is_dir(), reason="S6 fixture missing")
def test_live_s6_separates_service_from_network(client, make_user, tmp_path):
    _, requirements, findings = analyse(client, make_user, package_zip(tmp_path, "s6_service_stopped"))
    assert failing(requirements) == {"SVC-01"}
    [f] = findings
    assert f["type"] == "service_stopped" and "not a network problem" in f["summary"], f


@pytest.mark.skipif(not (CHECKS / "s7_port_shutdown").is_dir(), reason="S7 fixture missing")
def test_live_s7_names_the_shut_port(client, make_user, tmp_path):
    _, requirements, findings = analyse(client, make_user, package_zip(tmp_path, "s7_port_shutdown"))
    statuses = {r["code"]: r for r in requirements}
    assert {c for c, r in statuses.items() if r["status"] == "fail"} == {"REQ-05"}, requirements
    # Anything else that is not a pass must be UNKNOWN with Batfish's own reason, never a silent pass.
    for code, r in statuses.items():
        if r["status"] == "unknown":
            assert any("The analysis could not test" in n for n in r["notes"]), r
    [f] = findings
    assert f["type"] == "port_shutdown" and "SW2 GigabitEthernet0/2" in f["summary"], f


@pytest.mark.skipif(not (CHECKS / "s8_allow_all").is_dir(), reason="S8 fixture missing")
def test_live_s8_groups_violations_under_policy_5(client, make_user, tmp_path):
    _, requirements, findings = analyse(client, make_user, package_zip(tmp_path, "s8_allow_all"))
    assert failing(requirements) == {"REQ-07", "REQ-08", "REQ-16", "REQ-17"}
    by_type = {f["type"]: f for f in findings}
    assert set(by_type) == {"excess_access", "broad_rule"}, findings
    for f in findings:  # the violations and the broad rule share the same evidence: policy 5
        assert f["grouping_key"] == "i-fw:policy:5", f
        assert set(f["requirement_codes"]) == {"REQ-07", "REQ-08", "REQ-16", "REQ-17"}



def test_live_topology_and_paths_on_the_baseline(client, make_user, tmp_path):
    run, _, _ = analyse(client, make_user, package_zip(tmp_path, None))
    headers = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    topo = client.get(f"/snapshots/{run['snapshot_id']}/topology").json()
    assert (len(topo["devices"]), len(topo["links"])) == (12, 11)
    assert topo["markers_run"]["id"] == run["id"] and topo["markers"] == []

    def path(source, destination, protocol, port):
        response = client.post(f"/runs/{run['id']}/paths", headers=headers,
                               json={"source": source, "destination": destination, "protocol": protocol, "port": port})
        assert response.status_code == 200, response.text
        return response.json()

    allowed = path("app-s", "db-s", "TCP", 1433)
    assert allowed["outcome"] == "accepted" and "i-fw" in [h["node"] for h in allowed["hops"]]
    blocked = path("hr-pc", "db-s", "TCP", 1433)
    assert blocked["outcome"] == "failed" and blocked["decision"]["device"] == "i-fw", blocked


# ---------------- Simulation Lab with real Batfish: each scenario's fix, tested on a copy ----------------
def simulate_fix(client, make_user, tmp_path, scenario: str, finding_type: str, change: dict) -> dict:
    run, _, findings = analyse(client, make_user, package_zip(tmp_path, scenario))
    headers = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    finding = next(f for f in findings if f["type"] == finding_type)
    candidate = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": change}).json()
    assert candidate["validation"] == "valid", candidate["validation_notes"]
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["candidate_run"]["status"] == "done", view["candidate_run"]
    assert view["comparison"]["base_run_id"] == run["id"]
    return view


FIXES = [
    ("s2_required_access", "policy_deny",
     {"type": "firewall_policy", "device": "i-fw", "operation": "set_action", "policy_id": "40", "action": "accept"}),
    ("s3_broad_ssh", "excess_access",
     {"type": "firewall_policy", "device": "i-fw", "operation": "set_source", "policy_id": "50", "srcaddr": ["IT-PC"]}),
    ("s4_missing_route", "missing_route",
     {"type": "static_route", "device": "p-fw", "network": "10.10.30.0/24", "gateway": "10.0.0.6", "interface": "port2"}),
    ("s5_missing_vlan", "missing_vlan",
     {"type": "trunk_vlan", "device": "sw2", "interface": "GigabitEthernet0/24", "vlan": 40}),
    ("s7_port_shutdown", "port_shutdown",
     {"type": "no_shutdown", "device": "sw2", "interface": "GigabitEthernet0/2"}),
    ("s8_allow_all", "excess_access",
     {"type": "firewall_policy", "device": "i-fw", "operation": "delete_policy", "policy_id": "5"}),
]


@pytest.mark.parametrize("scenario,finding_type,change", FIXES, ids=[f[0] for f in FIXES])
def test_live_fix_is_verified(client, make_user, tmp_path, scenario, finding_type, change):
    if not (CHECKS / scenario).is_dir():
        pytest.skip(f"{scenario} fixture missing")
    view = simulate_fix(client, make_user, tmp_path, scenario, finding_type, change)
    assert view["result_state"] == "verified"
    assert view["comparison"]["verdict"] == "fix_works", view["comparison"]


def test_live_s6_service_fix_is_projected(client, make_user, tmp_path):
    if not (CHECKS / "s6_service_stopped").is_dir():
        pytest.skip("S6 fixture missing")
    view = simulate_fix(client, make_user, tmp_path, "s6_service_stopped", "service_stopped",
                        {"type": "assume_service", "asset_id": "web-s", "service": "web"})
    assert view["result_state"] == "projected"
    assert view["comparison"]["verdict"] == "fix_needs_review"
    assert view["comparison"]["target_result"] == "projected"
    assert view["comparison"]["groups"]["fixed"] == ["SVC-01"]


def test_live_wrong_fix_is_reported_as_incomplete(client, make_user, tmp_path):
    """Deleting policy 40 does not restore REQ-05 (no other policy permits it): TwinSight must say so."""
    if not (CHECKS / "s2_required_access").is_dir():
        pytest.skip("S2 fixture missing")
    view = simulate_fix(client, make_user, tmp_path, "s2_required_access", "policy_deny",
                        {"type": "firewall_policy", "device": "i-fw", "operation": "delete_policy", "policy_id": "40"})
    assert view["comparison"]["verdict"] == "fix_incomplete"
    assert "REQ-05" in view["comparison"]["groups"]["still_failing"]
