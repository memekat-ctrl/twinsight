"""W2 — issue tracking through the real API: Apply, re-analysis, rollback, branches, latest-attempt states, privacy.

The fake analysis engine reads the loaded configuration files, so interface states come from the package that was
actually analysed (the version's own copy), never from a fixed answer.
"""
from pathlib import Path

import pytest
from sqlalchemy import select

from app.models import AnalysisRun, TwinVersion
from app.services.interface_facts import cisco_interfaces
from tests.conftest import PASSWORD
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_simulation_api import FileAwareBatfish
from tests.test_twin import BrokenBatfish, simulated
from tests.package_factory import package_files

TWO_SHUT = ("hostname SW1\n!\ninterface GigabitEthernet0/1\n switchport mode access\n shutdown\n!\n"
            "interface GigabitEthernet0/2\n switchport mode access\n shutdown\n!\nend\n")
ONE_SHUT = ("hostname SW1\n!\ninterface GigabitEthernet0/1\n switchport mode access\n!\n"
            "interface GigabitEthernet0/2\n switchport mode access\n shutdown\n!\nend\n")


class InterfaceAwareBatfish(FileAwareBatfish):
    """Like FileAwareBatfish, and reports each configured interface's admin state from the loaded files."""

    def load_snapshot(self, network, snapshot, network_dir):
        super().load_snapshot(network, snapshot, network_dir)
        # keyed by the configured hostname, as the engine names nodes (a renamed asset keeps its file name)
        self.configs = {}
        for p in (Path(network_dir) / "configs").glob("*.cfg"):
            text = p.read_text()
            node = next((line.split(None, 1)[1].strip().lower() for line in text.splitlines()
                         if line.lower().startswith("hostname ")), p.stem.lower())
            self.configs[node] = text

    def question(self, name, **kwargs):
        if name == "interfaceProperties":
            rows = []
            for node, text in self.configs.items():
                for iface, d in cisco_interfaces(text).items():
                    rows.append({"Interface": f"{node}[{iface}]", "Admin_Up": not d.get("shutdown"),
                                 "Active": not d.get("shutdown"),
                                 "Switchport_Mode": str(d.get("mode") or "NONE").upper()})
            return rows
        return super().question(name, **kwargs)


def start(client, make_user, fake, sw1=ONE_SHUT, email="analyst@example.com"):
    fake["bf"] = InterfaceAwareBatfish()
    files = package_files()
    files["package/network/configs/sw1.cfg"] = sw1
    headers, snapshot = sign_in_and_upload(client, make_user, email, files=files)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    return headers, snapshot, run_id


def no_shut(port):
    return {"type": "no_shutdown", "device": "sw1", "interface": port}


def finding(client, run_id, kind):
    return next(f for f in client.get(f"/runs/{run_id}/findings").json() if f["type"] == kind)


def issues(client, snapshot, version=None):
    suffix = "" if version is None else f"?version={version}"
    response = client.get(f"/snapshots/{snapshot['id']}/issues{suffix}")
    assert response.status_code == 200, response.text
    return response.json()


def test_each_new_analysis_stores_the_interface_states_it_analysed(client, make_user, fake, db_factory):
    start(client, make_user, fake)
    with db_factory() as db:
        run = db.scalar(select(AnalysisRun))
        state = {(r["node"], r["interface"]): r["admin_up"] for r in run.config_facts["interfaces"]}
    assert state[("sw1", "GigabitEthernet0/2")] is False and state[("sw1", "GigabitEthernet0/1")] is True


def test_apply_closes_the_shutdown_issue_with_provenance(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake)
    before = issues(client, snapshot)
    [shut] = [i for i in before["issues"] if i["type"] == "port_shutdown"]
    assert before["state"] == "ready" and shut["status"] == "open" and shut["revealed_in"] is None
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    applied = client.post(f"/candidates/{cid}/apply", headers=headers).json()
    after = issues(client, snapshot)
    [shut] = [i for i in after["issues"] if i["type"] == "port_shutdown"]
    assert after["version"]["number"] == 1 and after["run"]["id"] == applied["run"]["id"]
    assert shut["status"] == "closed" and shut["closed_in"] == {"version": 1, "candidate_id": cid}
    assert shut["label"] == f"Closed in v1 by candidate #{cid}" and shut["last_seen"]["run_id"] == run0
    overview = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert overview["issues"]["state"] == "ready" and overview["issues"]["counts"]["closed"] >= 1
    assert overview["issues"]["counts"]["open"] == after["counts"]["open"]


def test_fixing_one_port_closes_it_and_reveals_the_next_problem(client, make_user, fake):
    """Both ports shut: fixing the destination's port closes that issue; the access still fails and the remaining
    failure is a NEW open issue, revealed after applying v1. Issues and requirements are tracked separately."""
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    run1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["run"]["id"]
    reqs = {r["code"]: r["status"] for r in client.get(f"/runs/{run1}/requirements").json()}
    assert reqs["REQ-01"] == "fail"
    result = issues(client, snapshot)["issues"]
    closed = [i for i in result if i["status"] == "closed"]
    revealed = [i for i in result if i["status"] == "open"]
    assert [i["type"] for i in closed] == ["port_shutdown"] and closed[0]["closed_in"]["candidate_id"] == cid
    assert revealed and all(i["revealed_in"] == 1 and i["label"] == "Open – revealed after applying v1" for i in revealed)


def test_an_older_analysis_without_interface_states_cannot_confirm(client, make_user, fake, db_factory):
    headers, snapshot, run0 = start(client, make_user, fake)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    run1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["run"]["id"]
    with db_factory() as db:
        db.get(AnalysisRun, run1).config_facts = None          # as if analysed before W2
        db.commit()
    [shut] = [i for i in issues(client, snapshot)["issues"] if i["type"] == "port_shutdown"]
    assert shut["status"] == "not_confirmed" and "Run the analysis again" in shut["evidence"][0]


@pytest.mark.parametrize("status,state", [("queued", "updating"), ("running", "updating"),
                                          ("failed", "verification_unavailable"),
                                          ("blocked", "verification_unavailable")])
def test_the_latest_attempt_decides_and_older_successes_are_never_used(client, make_user, fake, db_factory, status, state):
    headers, snapshot, run0 = start(client, make_user, fake)
    assert issues(client, snapshot)["state"] == "ready"                  # a completed analysis exists for v0 ...
    with db_factory() as db:
        v0 = db.scalar(select(TwinVersion))
        db.add(AnalysisRun(snapshot_id=snapshot["id"], kind="original", status=status, started_by=1,
                           version_id=v0.id, batfish_network="n", batfish_snapshot="s"))
        db.commit()
    result = issues(client, snapshot)                                    # ... but the LATEST attempt decides
    assert result["state"] == state and result["issues"] is None and result["counts"] is None and result["note"]
    overview = client.get(f"/snapshots/{snapshot['id']}/overview").json()
    assert overview["issues"]["state"] == state and overview["issues"]["counts"] is None


def test_failed_verification_after_apply_shows_no_statuses(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    fake["bf"] = BrokenBatfish()
    client.post(f"/candidates/{cid}/apply", headers=headers)
    result = issues(client, snapshot)
    assert result["version"]["number"] == 1 and result["state"] == "verification_unavailable"
    assert result["issues"] is None
    assert issues(client, snapshot, version=0)["state"] == "ready"      # v0 itself is still readable on request


def test_rollback_and_branches_follow_each_versions_own_ancestry(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    shut = finding(client, run0, "port_shutdown")["id"]
    c1 = simulated(client, headers, shut, no_shut("GigabitEthernet0/2"))
    client.post(f"/candidates/{c1}/apply", headers=headers)
    versions = client.get(f"/snapshots/{snapshot['id']}/versions").json()
    v0 = next(v for v in versions if v["number"] == 0)
    client.post(f"/versions/{v0['id']}/activate", headers=headers)
    active = issues(client, snapshot)
    assert active["version"]["number"] == 0
    assert all(i["status"] == "open" for i in active["issues"])           # v0's view: nothing closed yet
    assert any(i["status"] == "closed" for i in issues(client, snapshot, version=1)["issues"])   # v1 kept
    c2 = simulated(client, headers, shut, no_shut("GigabitEthernet0/1"))  # a branch from v0 fixing the OTHER port
    branch = client.post(f"/candidates/{c2}/apply", headers=headers).json()["version"]
    assert branch["number"] == 2 and branch["parent_id"] == v0["id"]
    on_branch = issues(client, snapshot)
    assert on_branch["version"]["number"] == 2
    assert not any(i["closed_in"] and i["closed_in"]["version"] == 1 for i in on_branch["issues"])  # v1 not in its history
    [still] = [i for i in on_branch["issues"] if i["type"] == "port_shutdown"]
    assert still["status"] == "open"                                       # Gi0/2 is still shut on this branch


def test_an_unknown_version_number_is_not_found(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake)
    assert client.get(f"/snapshots/{snapshot['id']}/issues?version=7").status_code == 404


def test_issues_are_private(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, email="alice@example.com")
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    assert client.get(f"/snapshots/{snapshot['id']}/issues").status_code == 404
    assert client.get(f"/snapshots/{snapshot['id']}/issues?version=0").status_code == 404


def _renamed(value, asset, service):
    if isinstance(value, dict):
        return {_renamed(k, asset, service): _renamed(v, asset, service) for k, v in value.items()}
    if isinstance(value, list):
        return [_renamed(v, asset, service) for v in value]
    return asset if value == "srv-1" else service if value == "web" else value


@pytest.mark.parametrize("asset,service,port", [("srv-1", "web", 443), ("node-z9", "ledger", 9443)])
def test_a_service_assumption_stays_projected_across_versions(client, make_user, fake, asset, service, port):
    files = {k: _renamed(v, asset, service) if isinstance(v, dict) else v for k, v in package_files().items()}
    files["package/network/configs/sw1.cfg"] = ONE_SHUT
    files["package/network/configs/srv-1.cfg"] = files["package/network/configs/srv-1.cfg"].replace("SRV-1", asset.upper())
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False, port=port)
    files["package/requirements.json"]["services"][0]["port"] = port
    fake["bf"] = InterfaceAwareBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run0 = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    [svc] = [i for i in issues(client, snapshot)["issues"] if i["type"] == "service_stopped"]
    assert svc["status"] == "open"
    cid = simulated(client, headers, finding(client, run0, "service_stopped")["id"],
                    {"type": "assume_service", "asset_id": asset, "service": service})
    client.post(f"/candidates/{cid}/apply", headers=headers)

    def projected(closed=0):
        [svc] = [i for i in issues(client, snapshot)["issues"] if i["type"] == "service_stopped"]
        assert svc["status"] == "projected" and svc["closed_in"] is None
        assert svc["label"] == "Projected as resolved; pending fresh evidence"
        assert any("stopped" in e for e in svc["evidence"])        # the recorded observation stays visible
        overview = client.get(f"/snapshots/{snapshot['id']}/overview").json()
        assert overview["issues"]["counts"]["projected"] == 1 and overview["issues"]["counts"]["closed"] == closed
        assert overview["requirements"]["projected_pass"] == 1
    projected()                                                   # v1 (W1 gap: it used to disappear)
    rerun = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    projected()                                                   # re-analysis of v1
    c2 = simulated(client, headers, finding(client, rerun, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    client.post(f"/candidates/{c2}/apply", headers=headers)
    projected(closed=1)                     # v2, after an unrelated configuration repair (the port issue is closed)
    assert issues(client, snapshot)["version"]["number"] == 2
