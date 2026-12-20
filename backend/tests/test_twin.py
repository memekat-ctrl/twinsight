"""W1 — the working twin: versions, Apply to twin, accumulation of repairs, rollback with branches, downloads,
and never presenting an older version's results as current."""
import io
import zipfile

from tests.conftest import PASSWORD
from tests.package_factory import package_files
from tests.test_analysis_api import FakeBatfish, fake, sign_in_and_upload  # noqa: F401
from tests.test_simulation_api import FileAwareBatfish

TWO_SHUT = ("hostname SW1\n!\ninterface GigabitEthernet0/1\n switchport mode access\n shutdown\n!\n"
            "interface GigabitEthernet0/2\n switchport mode access\n shutdown\n!\nend\n")


def no_shut(port):
    return {"type": "no_shutdown", "device": "sw1", "interface": port}


def start(client, make_user, fake, email="analyst@example.com"):
    fake["bf"] = FileAwareBatfish()
    files = package_files()
    files["package/network/configs/sw1.cfg"] = TWO_SHUT
    headers, snapshot = sign_in_and_upload(client, make_user, email, files=files)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    return headers, snapshot, run_id


def finding_of(client, run_id):
    return client.get(f"/runs/{run_id}/findings").json()[0]["id"]


def simulated(client, headers, finding_id, change):
    c = client.post(f"/findings/{finding_id}/candidates", headers=headers, json={"change": change}).json()
    client.post(f"/candidates/{c['id']}/simulate", headers=headers)
    return c["id"]


def overview(client, snapshot):
    return client.get(f"/snapshots/{snapshot['id']}/overview").json()


def test_version_zero_is_the_upload_and_owns_its_runs(client, make_user, fake):
    headers, snapshot, run_id = start(client, make_user, fake)
    [v0] = client.get(f"/snapshots/{snapshot['id']}/versions").json()
    assert (v0["number"], v0["active"], v0["latest_run"]["id"]) == (0, True, run_id)
    assert overview(client, snapshot)["active_version"]["number"] == 0


def test_apply_needs_a_valid_simulated_candidate(client, make_user, fake):
    headers, snapshot, run_id = start(client, make_user, fake)
    c = client.post(f"/findings/{finding_of(client, run_id)}/candidates", headers=headers, json={"change": no_shut("GigabitEthernet0/2")}).json()
    refused = client.post(f"/candidates/{c['id']}/apply", headers=headers)
    assert refused.status_code == 409 and "Simulate this candidate" in refused.json()["detail"]
    assert client.post(f"/candidates/{c['id']}/apply").status_code in (401, 403)            # CSRF required


def test_an_unapplied_candidate_never_changes_the_active_twin(client, make_user, fake):
    headers, snapshot, run_id = start(client, make_user, fake)
    simulated(client, headers, finding_of(client, run_id), no_shut("GigabitEthernet0/2"))
    o = overview(client, snapshot)
    assert o["active_version"]["number"] == 0 and o["results_run"]["id"] == run_id


def test_apply_creates_a_version_and_a_fresh_analysis_and_repairs_accumulate(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake)
    c1 = simulated(client, headers, finding_of(client, run0), no_shut("GigabitEthernet0/2"))
    applied = client.post(f"/candidates/{c1}/apply", headers=headers).json()
    assert applied["version"]["number"] == 1 and applied["run"]["status"] == "queued"
    o = overview(client, snapshot)
    run1 = applied["run"]["id"]
    assert o["active_version"]["number"] == 1 and o["results_run"]["id"] == run1      # the NEW version's analysis
    # v1 still fails (Gi0/1 is still shut): repair it ON TOP of v1
    c2 = simulated(client, headers, finding_of(client, run1), no_shut("GigabitEthernet0/1"))
    applied2 = client.post(f"/candidates/{c2}/apply", headers=headers).json()
    run2 = applied2["run"]["id"]
    reqs = {r["code"]: r["status"] for r in client.get(f"/runs/{run2}/requirements").json()}
    assert reqs["REQ-01"] == "pass"            # only possible if v2 kept v1's repair as well
    v2_zip = zipfile.ZipFile(io.BytesIO(client.get(f"/versions/{applied2['version']['id']}/package").content))
    assert "\n shutdown" not in v2_zip.read("network/configs/sw1.cfg").decode()   # no port is shut down any more
    v0_id = client.get(f"/snapshots/{snapshot['id']}/versions").json()[0]["id"]
    v0_zip = zipfile.ZipFile(io.BytesIO(client.get(f"/versions/{v0_id}/package").content))
    assert v0_zip.read("network/configs/sw1.cfg").decode().count("\n shutdown") == 2   # the upload is untouched


def test_a_candidate_built_on_an_older_version_cannot_be_applied(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake)
    finding = finding_of(client, run0)
    first = simulated(client, headers, finding, no_shut("GigabitEthernet0/2"))
    second = simulated(client, headers, finding, no_shut("GigabitEthernet0/1"))
    client.post(f"/candidates/{first}/apply", headers=headers)
    refused = client.post(f"/candidates/{second}/apply", headers=headers)
    assert refused.status_code == 409 and "built on v0; the twin is now at v1" in refused.json()["detail"]
    old = client.post(f"/findings/{finding}/candidates", headers=headers, json={"change": no_shut("GigabitEthernet0/1")})
    assert old.status_code >= 400 and "belongs to v0; the twin is now at v1" in old.json()["detail"]


def test_rollback_moves_the_pointer_and_keeps_branches(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake)
    c1 = simulated(client, headers, finding_of(client, run0), no_shut("GigabitEthernet0/2"))
    client.post(f"/candidates/{c1}/apply", headers=headers)
    v0 = client.get(f"/snapshots/{snapshot['id']}/versions").json()[0]
    assert client.post(f"/versions/{v0['id']}/activate", headers=headers).json()["active"] is True
    o = overview(client, snapshot)
    assert o["active_version"]["number"] == 0 and o["results_run"]["id"] == run0         # v0's own results again
    c3 = simulated(client, headers, finding_of(client, run0), no_shut("GigabitEthernet0/1"))
    branch = client.post(f"/candidates/{c3}/apply", headers=headers).json()["version"]
    versions = {v["number"]: v for v in client.get(f"/snapshots/{snapshot['id']}/versions").json()}
    assert set(versions) == {0, 1, 2} and branch["parent_id"] == v0["id"] and versions[2]["active"]   # v1 is kept


class BrokenBatfish(FileAwareBatfish):
    def load_snapshot(self, network, snapshot, network_dir):
        raise ConnectionError("the analysis engine is not reachable")


def test_failed_verification_never_shows_the_older_versions_results(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake)
    c1 = simulated(client, headers, finding_of(client, run0), no_shut("GigabitEthernet0/2"))
    fake["bf"] = BrokenBatfish()
    client.post(f"/candidates/{c1}/apply", headers=headers)
    o = overview(client, snapshot)
    assert o["active_version"]["number"] == 1
    assert o["latest_run"]["status"] == "failed" and o["results_run"] is None            # not v0's results


def test_versions_are_private(client, make_user, fake):
    headers, snapshot, run0 = start(client, make_user, fake, "alice@example.com")
    v0 = client.get(f"/snapshots/{snapshot['id']}/versions").json()[0]
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    assert client.get(f"/snapshots/{snapshot['id']}/versions").status_code == 404
    assert client.get(f"/versions/{v0['id']}/package").status_code == 404
