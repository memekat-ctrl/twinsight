"""Uploading packages, ownership and the audit trail."""
import hashlib
from pathlib import Path

from sqlalchemy import select

from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.models import AuditLog, Snapshot
from tests.conftest import PASSWORD
from tests.package_factory import make_zip, package_files


def sign_in(client, email):
    assert client.post("/auth/login", json={"email": email, "password": PASSWORD}).status_code == 200
    return {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}


def upload(client, headers, data: bytes, name="package.zip"):
    return client.post("/snapshots", headers=headers, files={"file": (name, data, "application/zip")})


def test_upload_requires_sign_in_and_csrf(client, make_user):
    make_user()
    data = make_zip(package_files())
    assert upload(client, {}, data).status_code in (401, 403)  # not signed in, no CSRF token
    headers = sign_in(client, "analyst@example.com")
    assert upload(client, {}, data).status_code == 403  # signed in, but no CSRF header
    assert upload(client, headers, data).status_code == 201


def test_valid_upload_is_stored_owned_and_hashed(client, make_user, settings, db_factory):
    user = make_user()
    headers = sign_in(client, "analyst@example.com")
    data = make_zip(package_files())
    response = upload(client, headers, data)
    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "ready" and body["owner_id"] == user.id
    assert body["name"] == "Test package" and body["synthetic"] is True
    assert body["package_hash"] == hashlib.sha256(data).hexdigest()
    assert "storage_path" not in body
    stored = db_factory().scalar(select(Snapshot))
    root = Path(settings.data_dir) / stored.storage_path
    assert (root / "network" / "configs" / "sw1.cfg").is_file()
    assert not list((Path(settings.data_dir) / "incoming").iterdir())  # temporary ZIP removed


def test_unsafe_zip_is_rejected_and_nothing_is_stored(client, make_user, db_factory):
    make_user()
    headers = sign_in(client, "analyst@example.com")
    files = package_files()
    files["../escape.txt"] = "x"
    response = upload(client, headers, make_zip(files))
    assert response.status_code == 400 and "Unsafe path" in response.json()["detail"]
    db = db_factory()
    assert db.scalar(select(Snapshot)) is None
    assert db.scalar(select(AuditLog).where(AuditLog.action == "upload_rejected")) is not None


def test_inconsistent_package_is_stored_as_blocked_with_reasons(client, make_user):
    make_user()
    headers = sign_in(client, "analyst@example.com")
    files = package_files()
    files.pop("package/network/batfish/layer1_topology.json")
    body = upload(client, headers, make_zip(files)).json()
    assert body["status"] == "blocked"
    assert any(i["code"] == "missing_cabling" for i in body["package_check"]["issues"])


def test_other_users_cannot_see_a_snapshot_even_by_id(client, make_user):
    make_user("alice@example.com")
    make_user("bob@example.com")
    alice = sign_in(client, "alice@example.com")
    snapshot_id = upload(client, alice, make_zip(package_files())).json()["id"]
    assert client.get(f"/snapshots/{snapshot_id}").status_code == 200

    client.cookies.clear()
    sign_in(client, "bob@example.com")
    assert client.get(f"/snapshots/{snapshot_id}").status_code == 404
    assert client.get("/snapshots/999999").status_code == 404  # same answer as "doesn't exist"
    assert client.get("/snapshots").json() == []


def test_admin_can_see_other_users_snapshots(client, make_user):
    make_user("alice@example.com")
    make_user("admin@example.com", role="admin")
    alice = sign_in(client, "alice@example.com")
    snapshot_id = upload(client, alice, make_zip(package_files())).json()["id"]
    client.cookies.clear()
    sign_in(client, "admin@example.com")
    assert client.get(f"/snapshots/{snapshot_id}").status_code == 200
    assert [s["id"] for s in client.get("/snapshots").json()] == [snapshot_id]


def test_upload_is_recorded_in_audit_log(client, make_user, db_factory):
    make_user()
    headers = sign_in(client, "analyst@example.com")
    snapshot_id = upload(client, headers, make_zip(package_files())).json()["id"]
    row = db_factory().scalar(select(AuditLog).where(AuditLog.action == "upload"))
    assert row.target_type == "snapshot" and row.target_id == snapshot_id


def test_oversized_upload_is_refused_before_reading(client, make_user, monkeypatch, settings):
    import app.main as main
    monkeypatch.setattr(main, "get_settings", lambda: settings.model_copy(update={"max_upload_mb": 0}))
    make_user()
    headers = sign_in(client, "analyst@example.com")
    big = b"\0" * (2 * 1024 * 1024)
    assert upload(client, headers, big).status_code == 413
