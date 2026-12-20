"""Compliance endpoints: manual assessment of ONE twin version, stored results with line evidence read from
the version's own immutable package, Not assessed by default, stand-ins excluded, ownership enforced."""
import shutil
from pathlib import Path

from sqlalchemy import select

from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.models import Asset, ComplianceAssessment, ComplianceResult, Snapshot, TwinVersion
from tests.conftest import PASSWORD
from tests.package_factory import make_zip, package_files

FGT_CFG = """#config-version=FG60F-7.2.4-FW-build1396-221024:opmode=0:vdom=0:user=admin
config system global
    set hostname "CORE-FGT"
    set admintimeout 5
    set admin-lockout-threshold 3
    set admin-lockout-duration 900
    set strong-crypto enable
end
config system interface
    edit "internal"
        set vdom "root"
        set ip 10.0.10.1 255.255.255.0
        set allowaccess ping https ssh http
        set type physical
    next
    edit "wan"
        set vdom "root"
        set ip 203.0.113.9 255.255.255.0
        set type physical
    next
end
config firewall policy
    edit 1
        set srcintf "internal"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
        set schedule "always"
    next
end
"""


def firewall_package(cfg: str = FGT_CFG, software: dict | None = None) -> dict[str, object]:
    """The factory package plus a FortiGate; hosts keep their IOS stand-in configs (they have an `ip`)."""
    files = package_files()
    assets = files["package/assets.json"]["assets"]
    fw = {"id": "core-fgt", "display_name": "CORE-FGT", "batfish_node": "core-fgt", "role": "firewall",
          "config_file": "network/configs/core-fgt.cfg", "interfaces": ["internal", "wan"]}
    if software:
        fw["software"] = software
    assets.append(fw)
    assets[0]["model_type"] = "cisco_ios_endpoint_standin"
    files["package/network/configs/core-fgt.cfg"] = cfg
    files["package/network/batfish/layer1_topology.json"]["edges"].append(
        {"node1": {"hostname": "sw1", "interfaceName": "GigabitEthernet0/1"}, "node2": {"hostname": "core-fgt", "interfaceName": "internal"}})
    # sw1 Gi0/1 was cabled to pc-a: move pc-a to a third switch port so every port is used once
    assets[2]["interfaces"].append("GigabitEthernet0/3")
    files["package/network/batfish/layer1_topology.json"]["edges"][0]["node1"]["interfaceName"] = "GigabitEthernet0/3"
    return files


def sign_in(client, make_user, email="analyst@example.com"):
    make_user(email)
    assert client.post("/auth/login", json={"email": email, "password": PASSWORD}).status_code == 200
    return {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}


def upload(client, headers, files):
    response = client.post("/snapshots", headers=headers, files={"file": ("p.zip", make_zip(files), "application/zip")})
    assert response.status_code == 201, response.text
    snapshot = response.json()
    assert snapshot["status"] == "ready", snapshot
    return snapshot


def version0(client, snapshot_id: int) -> dict:
    [v0] = client.get(f"/snapshots/{snapshot_id}/versions").json()
    return v0


def test_profiles_are_listed_with_reference_identifiers_only(client, make_user):
    sign_in(client, make_user)
    profiles = client.get("/compliance/profiles").json()
    profile = next(p for p in profiles if p["id"] == "cis-fgt-7.0.x-v1.4.1-subset")
    assert len(profiles) >= 5
    assert profile["id"] == "cis-fgt-7.0.x-v1.4.1-subset" and profile["applies_to"]["min_version"] == "7.2.0"
    assert profile["reference"]["title"].startswith("CIS") and "not reproduced" in profile["reference"]["note"]
    assert [r["id"] for r in profile["recommendations"]] == ["2.1.7", "2.1.9", "2.2.2", "2.4.4", "2.4.5", "3.2"]
    assert profile["tailoring"] == {}


def test_a_version_is_not_assessed_until_someone_runs_an_assessment(client, make_user):
    headers = sign_in(client, make_user)
    snapshot = upload(client, headers, firewall_package())
    v0 = version0(client, snapshot["id"])
    out = client.get(f"/versions/{v0['id']}/compliance").json()
    assert out["status"] == "not_assessed" and out["assessment"] is None and out["version"]["number"] == 0
    assert "never carried over" in out["reason"] and [p["id"] for p in out["profiles"]]
    active = client.get(f"/snapshots/{snapshot['id']}/compliance").json()
    assert active["status"] == "not_assessed" and active["version"]["active"] is True


def test_assessment_reads_the_header_version_and_returns_line_evidence(client, make_user, db_factory):
    headers = sign_in(client, make_user)
    snapshot = upload(client, headers, firewall_package())
    v0 = version0(client, snapshot["id"])
    response = client.post(f"/versions/{v0['id']}/compliance", headers=headers)
    assert response.status_code == 201, response.text
    out = response.json()
    assert out["status"] == "assessed" and out["version"] == {"id": v0["id"], "number": 0, "snapshot_id": snapshot["id"], "active": True}
    assert out["assessment"]["profile_id"] == "cis-fgt-7.0.x-v1.4.1-subset" and out["assessment"]["profile_version"] == 2
    assert out["assessment"]["reference_id"] == "cis-fortigate-7.0.x-v1.4.1"
    assert "not the device's live" in out["note"]
    devices = {d["asset_id"]: d for d in out["devices"]}
    assert set(devices) == {"pc-a", "srv-1", "sw1", "core-fgt"}
    assert devices["pc-a"]["status"] == "not_assessed" and devices["pc-a"]["reason_code"] == "endpoint_standin"
    assert devices["srv-1"]["reason_code"] == "endpoint_standin" and devices["srv-1"]["results"] == []
    assert devices["sw1"]["reason_code"] == "no_vendor_information"
    fw = devices["core-fgt"]
    assert fw["status"] == "assessed" and fw["software"]["observed"]["version"] == "7.2.4" and fw["software"]["declared"] is None
    assert fw["reason"] == "Assessed as FortiOS 7.2.4 (read from the configuration header)."
    assert fw["evidence_available"] is True and fw["config_file"] == "network/configs/core-fgt.cfg"
    results = {r["recommendation"]["id"]: r for r in fw["results"]}
    assert {k: v["verdict"] for k, v in results.items()} == {
        "2.1.7": "unknown", "2.1.9": "pass", "2.2.2": "pass", "2.4.4": "pass", "2.4.5": "fail", "3.2": "pass"}
    access = results["2.4.5"]
    assert access["evidence"] == [{"file": "network/configs/core-fgt.cfg", "line": 13, "text": "set allowaccess ping https ssh http"}]
    assert access["recommendation"]["pages"] == "78-79" and access["recommendation"]["level"] == 1
    assert "internal allows http" in access["reason"] and "https, ssh" in access["correction"]
    assert results["2.1.9"]["evidence"][0]["line"] == 7 and results["2.1.9"]["correction"] is None
    assert results["2.1.7"]["reason_code"] == "section_absent" and results["2.1.7"]["evidence"] == []
    assert results["2.1.7"]["verdict_label"] == "Unknown" and results["3.2"]["params"]["total_policies"] == 1
    assert out["assessment"]["summary"]["verdicts"] == {"pass": 4, "fail": 1, "unknown": 1, "not_applicable": 0}
    assert out["assessment"]["summary"]["devices_assessed"] == 1 and out["assessment"]["summary"]["devices_not_assessed"] == 3
    # stored rows hold codes, parameters and line numbers; no configuration text and no benchmark text
    db = db_factory()
    rows = db.scalars(select(ComplianceResult)).all()
    assert len(rows) == 4 + 6
    for row in rows:
        blob = str(row.params) + str(row.lines)
        assert "allowaccess ping" not in blob and "Benchmark" not in blob
    device_row = next(r for r in rows if r.recommendation_id is None and r.config_file)
    assert len(device_row.config_sha256) == 64
    assert db.scalar(select(Asset).where(Asset.asset_key == "core-fgt")).snapshot_id == snapshot["id"]
    # the same result is served again by GET, and appears in the history
    again = client.get(f"/versions/{v0['id']}/compliance").json()
    assert again["assessment"]["id"] == out["assessment"]["id"]
    [entry] = client.get(f"/versions/{v0['id']}/compliance/history").json()
    assert entry["id"] == out["assessment"]["id"] and entry["status"] == "done"
    detail = client.get(f"/compliance/assessments/{out['assessment']['id']}").json()
    assert detail["devices"][0]["asset_id"] in devices


def test_declared_version_is_used_with_its_provenance_and_no_version_is_not_assessed(client, make_user):
    headers = sign_in(client, make_user)
    no_header = FGT_CFG.split("\n", 1)[1]
    snapshot = upload(client, headers, firewall_package(no_header))
    v0 = version0(client, snapshot["id"])
    out = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()
    fw = next(d for d in out["devices"] if d["asset_id"] == "core-fgt")
    assert fw["status"] == "not_assessed" and fw["reason_code"] == "version_unknown" and fw["results"] == []
    assert out["assessment"]["summary"]["devices_assessed"] == 0

    declared = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.2.6", "provenance": "synthetic_declared_test_target"}
    snapshot = upload(client, headers, firewall_package(no_header, software=declared))
    v0 = version0(client, snapshot["id"])
    out = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()
    fw = next(d for d in out["devices"] if d["asset_id"] == "core-fgt")
    assert fw["status"] == "assessed" and fw["software"]["declared"]["provenance"] == "synthetic_declared_test_target"
    assert fw["reason"] == "Assessed as FortiOS 7.2.6 (declared in the package's asset entry)."
    assert len(fw["results"]) == 6


def test_a_new_twin_version_starts_not_assessed_and_each_version_keeps_its_own_results(client, make_user, db_factory, settings):
    headers = sign_in(client, make_user)
    snapshot = upload(client, headers, firewall_package())
    v0 = version0(client, snapshot["id"])
    first = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()
    # a later version with a repaired copy of the package (what Apply would create)
    db = db_factory()
    stored = db.get(Snapshot, snapshot["id"])
    src = Path(settings.data_dir) / stored.storage_path
    dst_rel = f"versions/{snapshot['id']}/v1"
    shutil.copytree(src, Path(settings.data_dir) / dst_rel)
    fixed = (Path(settings.data_dir) / dst_rel / "network/configs/core-fgt.cfg")
    fixed.write_text(fixed.read_text().replace("set allowaccess ping https ssh http", "set allowaccess ping https ssh"))
    v1 = TwinVersion(snapshot_id=snapshot["id"], number=1, parent_id=v0["id"], storage_path=dst_rel, created_by=stored.uploaded_by)
    db.add(v1)
    stored.active_version_id = None
    db.commit()
    db.refresh(v1)
    stored.active_version_id = v1.id
    db.commit()
    fresh = client.get(f"/versions/{v1.id}/compliance").json()
    assert fresh["status"] == "not_assessed" and fresh["version"]["number"] == 1
    assert client.get(f"/snapshots/{snapshot['id']}/compliance").json()["status"] == "not_assessed"   # active = v1
    assert client.get(f"/versions/{v0['id']}/compliance").json()["assessment"]["id"] == first["assessment"]["id"]
    second = client.post(f"/versions/{v1.id}/compliance", headers=headers).json()
    assert second["assessment"]["id"] != first["assessment"]["id"] and second["version"]["number"] == 1
    fw = next(d for d in second["devices"] if d["asset_id"] == "core-fgt")
    access = next(r for r in fw["results"] if r["recommendation"]["id"] == "2.4.5")
    assert access["verdict"] == "unknown" and access["reason_code"] == "access_not_stated"   # wan still unstated
    assert access["evidence"][0]["text"] == "set allowaccess ping https ssh"
    # v0 is untouched and still serves its own evidence from its own package
    old = client.get(f"/versions/{v0['id']}/compliance").json()
    fw0 = next(d for d in old["devices"] if d["asset_id"] == "core-fgt")
    assert next(r for r in fw0["results"] if r["recommendation"]["id"] == "2.4.5")["verdict"] == "fail"
    assert len(db.scalars(select(ComplianceAssessment)).all()) == 2


def test_evidence_text_is_withheld_when_the_file_no_longer_matches(client, make_user, db_factory, settings):
    headers = sign_in(client, make_user)
    snapshot = upload(client, headers, firewall_package())
    v0 = version0(client, snapshot["id"])
    client.post(f"/versions/{v0['id']}/compliance", headers=headers)
    stored = db_factory().get(Snapshot, snapshot["id"])
    cfg = Path(settings.data_dir) / stored.storage_path / "network/configs/core-fgt.cfg"
    cfg.write_text(cfg.read_text().replace("http\n", "\n"))     # simulate a changed stored file (never done by the app)
    out = client.get(f"/versions/{v0['id']}/compliance").json()
    fw = next(d for d in out["devices"] if d["asset_id"] == "core-fgt")
    assert fw["evidence_available"] is False
    access = next(r for r in fw["results"] if r["recommendation"]["id"] == "2.4.5")
    assert access["verdict"] == "fail" and access["evidence"] == [{"file": "network/configs/core-fgt.cfg", "line": 13, "text": None}]
    assert "no longer matches" in access["evidence_note"]


def test_unknown_profile_is_rejected_and_results_need_ownership_and_csrf(client, make_user):
    headers = sign_in(client, make_user)
    snapshot = upload(client, headers, firewall_package())
    v0 = version0(client, snapshot["id"])
    assert client.post(f"/versions/{v0['id']}/compliance", headers=headers, params={"profile_id": "nope"}).status_code == 400
    assert client.post(f"/versions/{v0['id']}/compliance").status_code == 403          # no CSRF header
    assessment = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()["assessment"]
    client.post("/auth/logout", headers=headers)
    assert client.get(f"/versions/{v0['id']}/compliance").status_code == 401
    sign_in(client, make_user, email="other@example.com")
    assert client.get(f"/versions/{v0['id']}/compliance").status_code == 404
    assert client.get(f"/compliance/assessments/{assessment['id']}").status_code == 404
    assert client.get(f"/versions/{v0['id']}/compliance/history").status_code == 404


def test_vdom_mode_export_is_assessed_in_its_scopes(client, make_user):
    headers = sign_in(client, make_user)
    cfg = """#config-version=FGT61E-7.2.6-FW-build1575-230509:opmode=0:vdom=1:user=admin
config vdom
edit root
next
end
config global
config system global
    set hostname "CORE-FGT"
    set admintimeout 30
end
config system interface
    edit "internal"
        set vdom "root"
        set allowaccess https ssh
    next
    edit "wan"
        set vdom "root"
        unset allowaccess
    next
end
end
config vdom
edit root
config firewall policy
    edit 9
        set action deny
        set service "ALL"
    next
end
next
end
"""
    snapshot = upload(client, headers, firewall_package(cfg))
    v0 = version0(client, snapshot["id"])
    out = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()
    fw = next(d for d in out["devices"] if d["asset_id"] == "core-fgt")
    results = {r["recommendation"]["id"]: r for r in fw["results"]}
    assert results["2.4.4"]["verdict"] == "fail" and results["2.4.4"]["scope"] == "global"
    assert results["2.4.5"]["verdict"] == "pass" and results["2.4.5"]["scope"] == "global"
    # policy 9 is a deny rule naming ALL: excluded from the scoped check, reported apart, its line among the evidence
    assert results["3.2"]["verdict"] == "pass" and results["3.2"]["reason_code"] == "no_permitting_policy_uses_all" and results["3.2"]["scope"] == "root"
    [excluded] = results["3.2"]["params"]["excluded"]
    assert (excluded["policy"], excluded["action"], excluded["excluded_as"]) == ("9", "deny", "deny_rule")
    assert any(e["text"] == 'set service "ALL"' for e in results["3.2"]["evidence"]) and "Not counted, reported separately" in results["3.2"]["reason"]
