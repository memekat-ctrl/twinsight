"""Starting analysis runs, with a fake Batfish standing in for the real one."""
import hashlib
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from app.api.runs import get_gateway_factory
from app.core.database import get_session_factory
from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.main import app
from app.models import AnalysisRun, AuditLog, Snapshot
from app.services.analysis import tree_hash
from tests.conftest import PASSWORD
from tests.package_factory import make_zip, package_files

SCHEDULE = {"Filename": "configs/sw1.cfg", "Line": 1, "Text": 'set schedule "always"',
            "Comment": "This syntax is unrecognized"}


class FakeBatfish:
    """Answers like Batfish would for the loaded package: parse status from `files`, the user-provided cable count
    from `cables`, and interfaces / effective layer-1 edges DERIVED FROM THE LOADED FILES (an IOS-style interface keeps
    its name; a cable binds when both of its endpoint names exist on the loaded devices, which is what the engine does)."""

    def __init__(self, files=None, cables=None, warnings=(), fail=False):
        """files / cables: force the counts the engine reports; None = count what the loaded package holds."""
        self.files, self.cables, self.warnings, self.fail = files, cables, list(warnings), fail
        self.loaded = []
        self.network_dir = None

    def versions(self):
        return {"pybatfish": "test"}

    def load_snapshot(self, network, snapshot, network_dir):
        if self.fail:
            raise ConnectionError("Batfish is not reachable")
        self.loaded.append((network, snapshot, Path(network_dir)))
        self.network_dir = Path(network_dir)

    def use_snapshot(self, network, snapshot):
        if self.fail:
            raise ValueError("snapshot not found")

    # ---- what the engine knows about the loaded files
    def _interfaces(self):
        """{node: {engine name: row}} from the loaded configs (IOS names kept; Declared_Names = [name])."""
        from app.services.interface_facts import cisco_interfaces
        out = {}
        if self.network_dir is None:
            return out
        for path in sorted((self.network_dir / "configs").glob("*.cfg")):
            text = path.read_text(encoding="utf-8")
            node = next((line.split(None, 1)[1].strip().lower() for line in text.splitlines()
                         if line.lower().startswith("hostname ")), path.stem.lower())
            for iface, d in cisco_interfaces(text).items():
                out.setdefault(node, {})[iface] = {"Interface": f"{node}[{iface}]", "Admin_Up": not d.get("shutdown"),
                                                   "Active": not d.get("shutdown"), "Declared_Names": [iface],
                                                   "Primary_Address": None, "All_Prefixes": []}
        return out

    def _user_edges(self):
        if self.network_dir is None:
            return []
        path = self.network_dir / "batfish" / "layer1_topology.json"
        return json.loads(path.read_text(encoding="utf-8")).get("edges", []) if path.exists() else []

    def _effective_edges(self):
        known = self._interfaces()
        rows = []
        for e in self._user_edges():
            ends = [(str(e[s]["hostname"]).lower(), str(e[s]["interfaceName"])) for s in ("node1", "node2")]
            if all(i in known.get(n, {}) for n, i in ends):
                rows.append({"Interface": f"{ends[0][0]}[{ends[0][1]}]", "Remote_Interface": f"{ends[1][0]}[{ends[1][1]}]"})
                rows.append({"Interface": f"{ends[1][0]}[{ends[1][1]}]", "Remote_Interface": f"{ends[0][0]}[{ends[0][1]}]"})
        return rows

    def question(self, name, **kwargs):
        if name == "interfaceProperties":
            return [row for rows in self._interfaces().values() for row in rows.values()]
        if name == "layer1Edges":
            return self._effective_edges()
        files = self.files if self.files is not None else (len(list((self.network_dir / "configs").glob("*.cfg"))) if self.network_dir else 3)
        cables = self.cables if self.cables is not None else (len(self._user_edges()) if self.network_dir else 2)
        return {"fileParseStatus": [{"File_Name": f"f{i}", "Status": "PASSED"} for i in range(files)],
                "parseWarning": self.warnings, "initIssues": [],
                "userProvidedLayer1Edges": [{} for _ in range(cables)],
                "layer3Edges": [], "routes": []}[name]

    def reachability(self, src, dst, start, protocol, port):
        return [{"disposition": "ACCEPTED", "hops": [], "text": "ok"}]

    def test_filters(self, *args):
        return []


@pytest.fixture
def fake(db_factory):
    holder = {"bf": FakeBatfish()}
    app.dependency_overrides[get_gateway_factory] = lambda: (lambda settings: holder["bf"])
    app.dependency_overrides[get_session_factory] = lambda: db_factory
    yield holder


def sign_in_and_upload(client, make_user, email="analyst@example.com", files=None):
    make_user(email)
    assert client.post("/auth/login", json={"email": email, "password": PASSWORD}).status_code == 200
    headers = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    data = make_zip(files or package_files())
    snapshot = client.post("/snapshots", headers=headers, files={"file": ("p.zip", data, "application/zip")}).json()
    return headers, snapshot


def test_analysis_runs_and_passes_the_gate(client, make_user, fake, settings, db_factory):
    headers, snapshot = sign_in_and_upload(client, make_user)
    response = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers)
    assert response.status_code == 202 and response.json()["status"] == "queued"
    run = client.get(f"/runs/{response.json()['id']}").json()  # background task has finished
    assert run["status"] == "done"
    assert run["parse_gate"]["gate"] == "passed" and run["parse_gate"]["cables_read"] == 2
    stored = db_factory().scalar(select(Snapshot))
    network_dir = Path(settings.data_dir) / stored.storage_path / "network"
    assert run["input_hash"] == tree_hash(network_dir)
    assert fake["bf"].loaded[0][2].resolve() == network_dir.resolve()
    assert run["batfish_network"].startswith(f"twinsight_s{snapshot['id']}_")


def test_each_run_gets_its_own_batfish_network(client, make_user, fake):
    headers, snapshot = sign_in_and_upload(client, make_user)
    first = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()
    second = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()
    assert first["batfish_network"] != second["batfish_network"]
    assert len(client.get(f"/snapshots/{snapshot['id']}/runs").json()) == 2


def test_unexpected_warning_blocks_the_run(client, make_user, fake):
    fake["bf"] = FakeBatfish(warnings=[dict(SCHEDULE, Text="edit 5", Comment="Policy edit block ignored")])
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "blocked" and run["parse_gate"]["problems"][0]["code"] == "unexpected_warning"


def test_known_schedule_warning_does_not_block(client, make_user, fake):
    fake["bf"] = FakeBatfish(warnings=[SCHEDULE, SCHEDULE])
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    assert client.get(f"/runs/{run_id}").json()["status"] == "done"


def test_cabling_not_read_blocks_the_run(client, make_user, fake):
    fake["bf"] = FakeBatfish(cables=0)
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "blocked" and run["parse_gate"]["problems"][0]["code"] == "cabling_not_read"


def test_batfish_down_marks_the_run_failed(client, make_user, fake):
    fake["bf"] = FakeBatfish(fail=True)
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "failed" and "not reachable" in run["error"]


def test_blocked_package_cannot_be_analysed(client, make_user, fake):
    files = package_files()
    files.pop("package/network/batfish/layer1_topology.json")
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    response = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers)
    assert response.status_code == 409


def test_analysis_needs_csrf_and_ownership(client, make_user, fake):
    headers, snapshot = sign_in_and_upload(client, make_user, "alice@example.com")
    assert client.post(f"/snapshots/{snapshot['id']}/analyse").status_code == 403
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    bob = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    assert client.post(f"/snapshots/{snapshot['id']}/analyse", headers=bob).status_code == 404
    assert client.get(f"/runs/{run_id}").status_code == 404
    assert client.get(f"/snapshots/{snapshot['id']}/runs").status_code == 404


def test_analysis_is_audited(client, make_user, fake, db_factory):
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    row = db_factory().scalar(select(AuditLog).where(AuditLog.action == "analyse"))
    assert row.target_type == "run" and row.target_id == run_id


def test_tree_hash_changes_when_any_file_changes(tmp_path):
    (tmp_path / "a.cfg").write_text("hostname A")
    first = tree_hash(tmp_path)
    (tmp_path / "a.cfg").write_text("hostname B")
    assert tree_hash(tmp_path) != first


class DenyingBatfish(FakeBatfish):
    """REQ-01 of the test package is denied by a named policy on a firewall."""

    def reachability(self, src, dst, start, protocol, port):
        from tests.fakes import firewall_trace
        return [firewall_trace("DENIED_OUT", node="fw1", in_if="port1", out_if="port2")]

    def test_filters(self, node, filters, start, src, dst, protocol, port):
        return [{"Action": "DENY", "Trace": "Matched policy named block-web: 7"}]


def test_requirement_results_and_findings_are_stored_and_served(client, make_user, fake):
    fake["bf"] = DenyingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    assert client.get(f"/runs/{run_id}").json()["status"] == "done"

    by_code = {r["code"]: r for r in client.get(f"/runs/{run_id}/requirements").json()}
    req = by_code["REQ-01"]
    assert (req["kind"], req["status"], req["coverage"], req["expected"]) == ("access", "fail", "sample", "allow")
    assert by_code["SVC-01"]["kind"] == "service" and by_code["IF-01"]["kind"] == "interface"

    [finding] = client.get(f"/runs/{run_id}/findings").json()
    assert finding["type"] == "policy_deny" and finding["requirement_codes"] == ["REQ-01"]
    assert "policy 7 (block-web)" in finding["summary"] and finding["review_status"] == "open"
    detail = client.get(f"/findings/{finding['id']}").json()
    assert detail["evidence"]["policy"]["policy_id"] == "7"


def test_passing_run_has_results_and_no_findings(client, make_user, fake):
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    results = client.get(f"/runs/{run_id}/requirements").json()
    assert {(r["code"], r["status"]) for r in results} == {("REQ-01", "pass"), ("SVC-01", "pass"), ("IF-01", "pass")}
    assert {r["coverage"] for r in results if r["kind"] != "access"} == {"recorded"}
    assert client.get(f"/runs/{run_id}/findings").json() == []


def test_findings_are_private_to_the_snapshot_owner(client, make_user, fake):
    fake["bf"] = DenyingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, "alice@example.com")
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    finding_id = client.get(f"/runs/{run_id}/findings").json()[0]["id"]
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    assert client.get(f"/runs/{run_id}/findings").status_code == 404
    assert client.get(f"/runs/{run_id}/requirements").status_code == 404
    assert client.get(f"/findings/{finding_id}").status_code == 404


def test_requirements_are_stored_once_per_snapshot(client, make_user, fake, db_factory):
    from app.models import Requirement
    headers, snapshot = sign_in_and_upload(client, make_user)
    client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers)
    client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers)
    assert len(db_factory().scalars(select(Requirement)).all()) == 3  # REQ-01, SVC-01, IF-01


def test_stopped_service_is_a_finding_and_the_network_is_cleared(client, make_user, fake):
    files = package_files()
    record = files["package/evidence/services.json"]["records"][0]
    record.update(state="stopped", listening=False)
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    statuses = {r["code"]: r["status"] for r in client.get(f"/runs/{run_id}/requirements").json()}
    assert statuses == {"REQ-01": "pass", "SVC-01": "fail", "IF-01": "pass"}
    [finding] = client.get(f"/runs/{run_id}/findings").json()
    assert finding["type"] == "service_stopped" and finding["requirement_codes"] == ["SVC-01"]
    assert "so this is a service problem, not a network problem" in finding["summary"]


class CrashingBatfish(FakeBatfish):
    def reachability(self, src, dst, start, protocol, port):
        raise ConnectionError("Batfish connection lost")


def test_failure_after_the_gate_keeps_the_evidence_already_collected(client, make_user, fake):
    fake["bf"] = CrashingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "failed" and "connection lost" in run["error"]
    assert run["parse_gate"]["gate"] == "passed"           # kept
    assert run["input_hash"] and run["engine_versions"]     # kept
    assert client.get(f"/runs/{run_id}/requirements").json() == []  # no half-written results


def test_requirement_results_expose_flows_and_records(client, make_user, fake):
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    by_code = {r["code"]: r for r in client.get(f"/runs/{run_id}/requirements").json()}
    [flow] = by_code["REQ-01"]["flows"]
    assert (flow["src"], flow["dst"], flow["protocol"], flow["port"]) == ("10.0.10.10", "10.0.10.20", "TCP", 443)
    assert flow["dispositions"]
    # traces are served as paths only: device names and outcome, never the stored steps, packets or policies
    assert flow["traces"] and all(set(t) == {"disposition", "nodes"} for t in flow["traces"])
    assert by_code["SVC-01"]["record"]["state"] == "running" and by_code["SVC-01"]["record"]["source"]
    assert by_code["SVC-01"]["problems"] == [] and by_code["REQ-01"]["record"] is None


def test_requirement_flows_carry_the_stored_trace_paths(client, make_user, fake, db_factory):
    """The Overview map draws each tested flow's path from these: the nodes of EVERY stored trace in order, with its
    outcome, read from what the run stored (nothing re-queried). A run stored before traces were kept gives []."""
    from app.models import RequirementResult
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    db = db_factory()
    rows = db.scalars(select(RequirementResult).where(RequirementResult.run_id == run_id)).all()
    stored = {r.id: r for r in rows if (r.detail or {}).get("flows")}
    served = [r for r in client.get(f"/runs/{run_id}/requirements").json() if r["flows"]]
    assert served and stored
    for result in stored.values():
        expected = [[{"disposition": t["disposition"], "nodes": [h["node"] for h in t["hops"]]} for t in f["traces"]]
                    for f in result.detail["flows"]]
        assert any([f["traces"] for f in r["flows"]] == expected for r in served)

    # (the fake engine records traces without hops; real node lists are checked below)
    # an older stored shape: renamed devices in the hops, one flow with no traces at all, one with a hop lacking a name
    result = next(iter(stored.values()))
    flows = [dict(result.detail["flows"][0], traces=[{"disposition": "DENIED_IN", "hops": [
                  {"node": "edge-gw-7", "steps": [{"action": "RECEIVED"}]}, {"steps": []}, {"node": "core-x2", "steps": []}],
                  "text": "full trace text", "packet": {"srcIp": "10.9.9.9"}}]),
             {k: v for k, v in result.detail["flows"][0].items() if k != "traces"}]
    result.detail = {**result.detail, "flows": flows}
    db.commit()
    served = {r["code"]: r for r in client.get(f"/runs/{run_id}/requirements").json()}
    [renamed, older] = next(r for r in served.values() if len(r["flows"]) == 2)["flows"]
    assert renamed["traces"] == [{"disposition": "DENIED_IN", "nodes": ["edge-gw-7", "core-x2"]}]
    assert older["traces"] == []
