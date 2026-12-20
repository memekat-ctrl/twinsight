"""Topology and interactive path tests: data from the package, markers from one named run,
ownership everywhere, CSRF on the POST, and 'unknown' kept when Batfish cannot test a flow."""
import pytest

from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.services.batfish_gateway import BatfishQueryError
from tests.conftest import PASSWORD
from tests.fakes import firewall_trace
from tests.package_factory import make_zip, package_files
from tests.test_analysis_api import DenyingBatfish, FakeBatfish, fake, sign_in_and_upload  # noqa: F401

PATH = {"source": "pc-a", "destination": "srv-1", "protocol": "TCP", "port": 443}


def analysed(client, make_user, fake, bf=None, email="analyst@example.com"):
    if bf is not None:
        fake["bf"] = bf
    headers, snapshot = sign_in_and_upload(client, make_user, email)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    return headers, snapshot, run_id


def test_topology_before_any_analysis_has_no_markers(client, make_user, fake):
    _, snapshot = sign_in_and_upload(client, make_user)
    topo = client.get(f"/snapshots/{snapshot['id']}/topology").json()
    assert {d["id"] for d in topo["devices"]} == {"pc-a", "srv-1", "sw1"}
    assert len(topo["links"]) == 2 and {"device": "sw1", "interface": "GigabitEthernet0/1"} in \
        [topo["links"][0]["a"], topo["links"][0]["b"]]
    assert {z["name"] for z in topo["zones"]} == {"Users", "Servers", "Internal"}
    assert topo["markers_run"] is None and topo["markers"] == [] and topo["note"]


def test_topology_markers_name_the_run_they_come_from(client, make_user, fake):
    _, snapshot, run_id = analysed(client, make_user, fake, DenyingBatfish())
    topo = client.get(f"/snapshots/{snapshot['id']}/topology").json()
    assert topo["markers_run"]["id"] == run_id
    [marker] = topo["markers"]
    assert marker["type"] == "policy_deny" and {"device": "fw1", "interface": "port2"} in marker["interfaces"]
    assert topo["requirement_counts"]["fail"] == 1
    assert client.get(f"/snapshots/{snapshot['id']}/topology?run_id={run_id}").json()["markers_run"]["id"] == run_id


def test_topology_rejects_a_run_from_another_snapshot(client, make_user, fake):
    headers, first, run_id = analysed(client, make_user, fake)
    second = client.post("/snapshots", headers=headers,
                         files={"file": ("p.zip", make_zip(package_files()), "application/zip")}).json()
    assert client.get(f"/snapshots/{second['id']}/topology?run_id={run_id}").status_code == 404


def test_topology_is_private(client, make_user, fake):
    _, snapshot = sign_in_and_upload(client, make_user, "alice@example.com")
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    assert client.get(f"/snapshots/{snapshot['id']}/topology").status_code == 404


def test_path_accepted_with_hops(client, make_user, fake):
    headers, _, run_id = analysed(client, make_user, fake)
    fake["bf"].reachability = lambda *a: [firewall_trace("ACCEPTED", action="PERMITTED")]
    result = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()
    assert result["outcome"] == "accepted" and result["dispositions"] == ["ACCEPTED"]
    assert [h["node"] for h in result["hops"]] == ["src", "i-fw", "dst"]
    assert result["flow"]["source"]["ip"] == "10.0.10.10" and "Not a live test" in result["note"]


def test_path_denied_names_the_deciding_policy(client, make_user, fake):
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    result = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()
    assert result["outcome"] == "failed" and result["dispositions"] == ["DENIED_OUT"]
    assert result["decision"]["device"] == "fw1" and result["decision"]["policy_id"] == "7"


def test_path_batfish_cannot_test_is_unknown(client, make_user, fake):
    headers, _, run_id = analysed(client, make_user, fake)

    def cannot(*args):
        raise BatfishQueryError("reachability", "No matching source locations")
    fake["bf"].reachability = cannot
    result = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).json()
    assert result["outcome"] == "unknown" and "No matching source locations" in result["reason"]


def test_path_needs_csrf_and_ownership(client, make_user, fake):
    headers, _, run_id = analysed(client, make_user, fake, email="alice@example.com")
    assert client.post(f"/runs/{run_id}/paths", json=PATH).status_code == 403
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    bob = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    assert client.post(f"/runs/{run_id}/paths", headers=bob, json=PATH).status_code == 404


@pytest.mark.parametrize("body,code", [
    (dict(PATH, port=None), 422),                       # TCP without port
    (dict(PATH, protocol="ICMP"), 422),                 # ICMP with a port
    (dict(PATH, protocol="HTTP"), 422),
    (dict(PATH, source="nope"), 400),                   # unknown device
    (dict(PATH, source="sw1"), 400),                    # a switch has no host address
    (dict(PATH, destination="pc-a"), 400),              # same device
])
def test_path_input_is_validated(client, make_user, fake, body, code):
    headers, _, run_id = analysed(client, make_user, fake)
    assert client.post(f"/runs/{run_id}/paths", headers=headers, json=body).status_code == code


def test_path_needs_a_completed_run(client, make_user, fake):
    headers, _, run_id = analysed(client, make_user, fake, FakeBatfish(cables=0))  # blocked run
    assert client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH).status_code == 409


def test_path_when_batfish_lost_the_snapshot(client, make_user, fake):
    headers, _, run_id = analysed(client, make_user, fake)
    fake["bf"].fail = True
    response = client.post(f"/runs/{run_id}/paths", headers=headers, json=PATH)
    assert response.status_code == 503 and "Run the analysis again" in response.json()["detail"]
