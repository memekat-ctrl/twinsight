"""Inventory data: every recorded observation as recorded, the backend's exact record match, targets and
declared enforcement. Nothing is chosen as 'current'."""
from app.core.security import CSRF_COOKIE, CSRF_HEADER
from tests.conftest import PASSWORD
from tests.package_factory import package_files
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401


def test_evidence_is_available_before_analysis_exactly_as_recorded(client, make_user, fake):
    _, snapshot = sign_in_and_upload(client, make_user)
    evidence = client.get(f"/snapshots/{snapshot['id']}/evidence").json()
    [svc] = evidence["services"]["records"]
    assert svc["index"] == 0 and svc["asset_id"] == "srv-1" and svc["state"] == "running"
    assert svc["observed_at"] and svc["source"]
    [iface] = evidence["interfaces"]["records"]
    assert iface["interface"] == "GigabitEthernet0/2" and iface["observed_at"]
    assert "not live status" in evidence["note"]


def test_duplicate_records_are_all_listed_and_the_check_stays_unknown(client, make_user, fake):
    files = package_files()
    first = files["package/evidence/services.json"]["records"][0]
    files["package/evidence/services.json"]["records"].append(dict(first, state="stopped", listening=False,
                                                                    observed_at="2026-10-14T10:00:00+03:00"))
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    records = client.get(f"/snapshots/{snapshot['id']}/evidence").json()["services"]["records"]
    assert [(r["index"], r["state"]) for r in records] == [(0, "running"), (1, "stopped")]  # both, separately
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    svc = {r["code"]: r for r in client.get(f"/runs/{run_id}/requirements").json()}["SVC-01"]
    assert svc["status"] == "unknown" and svc["record_index"] is None and svc["matching_records"] == [0, 1]


def test_requirement_results_name_target_exact_match_and_declared_enforcement(client, make_user, fake):
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    by = {r["code"]: r for r in client.get(f"/runs/{run_id}/requirements").json()}
    assert (by["SVC-01"]["target_asset"], by["SVC-01"]["record_index"], by["SVC-01"]["matching_records"]) == ("srv-1", 0, [0])
    assert (by["IF-01"]["target_asset"], by["IF-01"]["target_interface"]) == ("sw1", "GigabitEthernet0/2")
    assert by["REQ-01"]["enforced_by"] == [] and by["REQ-01"]["target_asset"] is None
    assert by["SVC-01"]["record_match_known"] is True


def test_evidence_is_private(client, make_user, fake):
    _, snapshot = sign_in_and_upload(client, make_user, "alice@example.com")
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    assert client.get(f"/snapshots/{snapshot['id']}/evidence").status_code == 404


def test_older_runs_say_the_match_was_not_recorded(client, make_user, fake, db_factory):
    from app.models import RequirementResult
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    session = db_factory()
    for row in session.query(RequirementResult).all():  # make it look like a run analysed before this change
        row.detail = {k: v for k, v in (row.detail or {}).items() if k not in ("record_index", "matching_records")}
    session.commit()
    svc = {r["code"]: r for r in client.get(f"/runs/{run_id}/requirements").json()}["SVC-01"]
    assert svc["record_match_known"] is False and svc["record_index"] is None
