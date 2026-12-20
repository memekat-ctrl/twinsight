"""Manage Users: administrators only (enforced on the API, not just hidden in the UI), the last-active-admin and
self-change rules, and session revocation on deactivation."""
import pytest
from fastapi.testclient import TestClient

from app.core.security import CSRF_COOKIE, CSRF_HEADER
from app.main import app
from app.models import AuditLog, User, UserSession
from tests.conftest import PASSWORD

ADMIN, ANALYST, OTHER = "admin@example.com", "analyst@example.com", "second@example.com"


def login(client, email, password=PASSWORD):
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}


def other_client(settings, db_factory):
    """A second, independent browser against the same database (its own cookie jar; the `client` fixture has already
    pointed the app at this test's database)."""
    return TestClient(app, base_url="https://testserver")


@pytest.fixture
def people(make_user):
    make_user(ADMIN, role="admin")
    make_user(ANALYST, role="analyst")


def ids(client):
    return {u["email"]: u["id"] for u in client.get("/users").json()}


# ------------------------------------------------------------------------------------------------ who may call it
def test_unauthenticated_requests_are_refused(client, people):
    assert client.get("/users").status_code == 401
    assert client.post("/users", json={"email": "x@example.com", "initial_password": PASSWORD, "role": "analyst"}).status_code == 401
    assert client.patch("/users/1", json={"role": "admin"}).status_code == 401


def test_an_analyst_calling_the_management_api_directly_is_denied_everywhere(client, people, db_factory):
    """Not the UI hiding a menu item: the API itself answers 403 to a signed-in analyst, with a valid CSRF header,
    for list, create and every kind of change — and nothing is written."""
    csrf = login(client, ANALYST)
    assert client.get("/users").status_code == 403
    assert client.post("/users", headers=csrf, json={"email": "mine@example.com", "initial_password": PASSWORD, "role": "admin"}).status_code == 403
    with db_factory() as db:
        by_email = {u.email: u.id for u in db.query(User)}
    admin_id, own_id = by_email[ADMIN], by_email[ANALYST]
    assert client.patch(f"/users/{own_id}", headers=csrf, json={"role": "admin"}).status_code == 403     # cannot promote self
    assert client.patch(f"/users/{admin_id}", headers=csrf, json={"is_active": False}).status_code == 403   # cannot deactivate the admin
    assert client.patch(f"/users/{admin_id}", headers=csrf, json={"role": "analyst"}).status_code == 403
    with db_factory() as db:
        assert db.query(User).count() == 2
        assert {u.email: (u.role, u.is_active) for u in db.query(User)} == {ADMIN: ("admin", True), ANALYST: ("analyst", True)}
    assert client.get("/auth/me").json()["role"] == "analyst"
    assert not db_factory().query(AuditLog).filter(AuditLog.action.like("user_%")).count()


def test_writes_need_the_csrf_header_even_for_an_admin(client, people):
    login(client, ADMIN)
    assert client.post("/users", json={"email": "x@example.com", "initial_password": PASSWORD, "role": "analyst"}).status_code == 403
    assert client.post("/users", headers={CSRF_HEADER: "wrong"}, json={"email": "x@example.com", "initial_password": PASSWORD, "role": "analyst"}).status_code == 403


# ------------------------------------------------------------------------------------------------ list / create
def test_admin_lists_users_with_password_and_google_flags(client, people):
    login(client, ADMIN)
    rows = client.get("/users").json()
    assert [r["email"] for r in rows] == [ADMIN, ANALYST]
    assert rows[0] == {**rows[0], "role": "admin", "is_active": True, "has_password": True, "google_linked": False}
    assert set(rows[0]) == {"id", "email", "role", "is_active", "has_password", "google_linked", "created_at", "last_login_at"}
    assert rows[0]["last_login_at"] is not None and rows[1]["last_login_at"] is None


def test_admin_creates_password_accounts_with_either_role_and_they_can_sign_in(client, people, settings, db_factory):
    csrf = login(client, ADMIN)
    r = client.post("/users", headers=csrf, json={"email": "  New.Analyst@Example.com ", "initial_password": PASSWORD, "role": "analyst"})
    assert r.status_code == 201, r.text
    assert r.json()["email"] == "new.analyst@example.com" and r.json()["role"] == "analyst" and r.json()["has_password"] is True
    r = client.post("/users", headers=csrf, json={"email": OTHER, "initial_password": PASSWORD, "role": "admin"})
    assert r.status_code == 201 and r.json()["role"] == "admin"
    # the initial password works (TwinSight does not force a change on first sign-in)
    fresh = other_client(settings, db_factory)
    assert fresh.post("/auth/login", json={"email": "new.analyst@example.com", "password": PASSWORD}).status_code == 200
    assert fresh.get("/auth/me").json()["role"] == "analyst"
    acts = [a.action for a in db_factory().query(AuditLog).filter_by(action="user_created")]
    assert acts == ["user_created", "user_created"]


def test_create_validation_duplicate_short_password_bad_role_bad_email(client, people, settings):
    csrf = login(client, ADMIN)
    post = lambda **kw: client.post("/users", headers=csrf, json={"email": OTHER, "initial_password": PASSWORD, "role": "analyst", **kw})
    assert post(email=ANALYST).status_code == 409
    assert post(email=ANALYST.upper()).status_code == 409                       # emails are normalised
    r = post(initial_password="short"); assert r.status_code == 422 and str(settings.min_password_length) in r.json()["detail"]
    assert post(role="superuser").status_code == 422
    assert post(email="not-an-email").status_code == 422
    assert len(client.get("/users").json()) == 2


# ------------------------------------------------------------------------------------------------ roles
def test_admin_changes_roles_both_ways_and_it_is_audited(client, people, db_factory):
    csrf = login(client, ADMIN)
    analyst_id = ids(client)[ANALYST]
    r = client.patch(f"/users/{analyst_id}", headers=csrf, json={"role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    r = client.patch(f"/users/{analyst_id}", headers=csrf, json={"role": "analyst"})
    assert r.status_code == 200 and r.json()["role"] == "analyst"
    changes = [a.details for a in db_factory().query(AuditLog).filter_by(action="user_role_changed")]
    assert changes == [{"from": "analyst", "to": "admin"}, {"from": "admin", "to": "analyst"}]
    assert client.patch("/users/9999", headers=csrf, json={"role": "analyst"}).status_code == 404


def test_an_admin_can_never_demote_or_deactivate_themself(client, people, make_user):
    make_user(OTHER, role="admin")                     # so the last-admin rule is not what stops it
    csrf = login(client, ADMIN)
    me = ids(client)[ADMIN]
    r = client.patch(f"/users/{me}", headers=csrf, json={"role": "analyst"})
    assert r.status_code == 409 and "own role" in r.json()["detail"]
    r = client.patch(f"/users/{me}", headers=csrf, json={"is_active": False})
    assert r.status_code == 409 and "own account" in r.json()["detail"]
    assert client.get("/auth/me").json()["role"] == "admin"
    assert client.patch(f"/users/{me}", headers=csrf, json={"role": "admin"}).status_code == 200   # a no-op on yourself is fine


def test_the_last_active_admin_cannot_be_demoted_or_deactivated_by_another_admin(client, people, make_user, settings, db_factory):
    """Two admins; one is deactivated, so the remaining one is the last active admin and is protected even from a
    reactivated-later third admin acting through a different session."""
    make_user(OTHER, role="admin")
    csrf = login(client, ADMIN)
    other_id = ids(client)[OTHER]
    # the OTHER admin is active: demoting ADMIN from OTHER's session would be allowed... but ADMIN first deactivates OTHER
    assert client.patch(f"/users/{other_id}", headers=csrf, json={"is_active": False}).status_code == 200
    # now ADMIN is the last active admin. Reactivate OTHER and let OTHER try to remove ADMIN while OTHER is admin too:
    assert client.patch(f"/users/{other_id}", headers=csrf, json={"is_active": True}).status_code == 200
    other = other_client(settings, db_factory)
    ocsrf = login(other, OTHER)
    admin_id = ids(other)[ADMIN]
    assert other.patch(f"/users/{admin_id}", headers=ocsrf, json={"role": "analyst"}).status_code == 200      # two active admins: allowed
    # OTHER is now the only active admin: nobody may demote or deactivate OTHER (ADMIN is an analyst now anyway)
    assert other.patch(f"/users/{other_id}", headers=ocsrf, json={"role": "analyst"}).status_code == 409
    assert other.patch(f"/users/{other_id}", headers=ocsrf, json={"is_active": False}).status_code == 409
    # promote ADMIN back, then OTHER can be demoted
    assert other.patch(f"/users/{admin_id}", headers=ocsrf, json={"role": "admin"}).status_code == 200
    csrf2 = login(client, ADMIN)
    r = client.patch(f"/users/{other_id}", headers=csrf2, json={"role": "analyst"})
    assert r.status_code == 200
    # ... and now ADMIN is the last one again
    other2 = other_client(settings, db_factory); o2 = login(other2, OTHER)
    assert other2.get("/users").status_code == 403                                                        # OTHER is an analyst
    assert client.patch(f"/users/{admin_id}", headers=csrf2, json={"is_active": False}).status_code == 409   # self + last admin


def test_a_deactivated_admin_does_not_count_as_an_active_admin(client, people, make_user):
    make_user(OTHER, role="admin")
    csrf = login(client, ADMIN)
    other_id = ids(client)[OTHER]
    assert client.patch(f"/users/{other_id}", headers=csrf, json={"is_active": False}).status_code == 200
    # OTHER is an inactive admin; demoting OTHER is fine (the rule protects *active* admins only)
    assert client.patch(f"/users/{other_id}", headers=csrf, json={"role": "analyst"}).status_code == 200


# ------------------------------------------------------------------------------------------------ deactivate / reactivate
def test_deactivation_revokes_every_live_session_immediately_and_blocks_both_sign_in_methods(client, people, settings, db_factory):
    """The analyst is signed in from two browsers. The moment the admin deactivates them, both browsers get 401 on
    their next request, the sessions are marked revoked in the database, and password login is refused."""
    browser_a = other_client(settings, db_factory); login(browser_a, ANALYST)
    browser_b = other_client(settings, db_factory); login(browser_b, ANALYST)
    assert browser_a.get("/auth/me").status_code == 200 and browser_b.get("/auth/me").status_code == 200
    csrf = login(client, ADMIN)
    analyst_id = ids(client)[ANALYST]
    with db_factory() as db:
        assert db.query(UserSession).filter_by(user_id=analyst_id, revoked_at=None).count() == 2
    r = client.patch(f"/users/{analyst_id}", headers=csrf, json={"is_active": False})
    assert r.status_code == 200 and r.json()["is_active"] is False
    assert browser_a.get("/auth/me").status_code == 401
    assert browser_b.get("/auth/me").status_code == 401
    assert browser_a.get("/snapshots").status_code == 401
    with db_factory() as db:
        assert db.query(UserSession).filter_by(user_id=analyst_id, revoked_at=None).count() == 0
        assert db.query(UserSession).filter_by(user_id=analyst_id).count() == 2
    assert browser_a.post("/auth/login", json={"email": ANALYST, "password": PASSWORD}).status_code == 401
    audit = db_factory().query(AuditLog).filter_by(action="user_deactivated").one()
    assert audit.target_id == analyst_id and audit.details == {"sessions_revoked": 2}
    # the admin's own session is untouched
    assert client.get("/auth/me").status_code == 200


def test_reactivation_restores_password_login_but_not_the_old_sessions(client, people, settings, db_factory):
    browser = other_client(settings, db_factory); login(browser, ANALYST)
    csrf = login(client, ADMIN)
    analyst_id = ids(client)[ANALYST]
    assert client.patch(f"/users/{analyst_id}", headers=csrf, json={"is_active": False}).status_code == 200
    r = client.patch(f"/users/{analyst_id}", headers=csrf, json={"is_active": True})
    assert r.status_code == 200 and r.json()["is_active"] is True
    assert browser.get("/auth/me").status_code == 401                                   # the revoked session stays revoked
    assert browser.post("/auth/login", json={"email": ANALYST, "password": PASSWORD}).status_code == 200
    assert browser.get("/auth/me").status_code == 200
    assert client.patch(f"/users/{analyst_id}", headers=csrf, json={"is_active": True}).status_code == 200   # idempotent
    assert db_factory().query(AuditLog).filter_by(action="user_reactivated").count() == 1


def test_deactivated_google_linked_account_cannot_sign_in_with_google_either(client, people, settings, db_factory):
    """Through the real callback: the existing `google_not_linked` path refuses an inactive account."""
    from app.api.google_auth import get_google_client
    from tests.test_google_auth import CLIENT_ID, FakeGoogle, callback, start
    settings.google_client_id, settings.google_client_secret = CLIENT_ID, "shh"
    app.dependency_overrides[get_google_client] = lambda: FakeGoogle(db_factory)
    try:
        browser = other_client(settings, db_factory); login(browser, ANALYST)
        _, state = start(browser, "link")
        assert callback(browser, state).headers["location"].endswith("/?google=linked")
        csrf = login(client, ADMIN)
        analyst_id = ids(client)[ANALYST]
        assert client.patch(f"/users/{analyst_id}", headers=csrf, json={"is_active": False}).status_code == 200
        browser.cookies.clear()
        _, state = start(browser, "login")
        assert callback(browser, state).headers["location"].endswith("/login?error=google_not_linked")
        assert browser.get("/auth/me").status_code == 401
    finally:
        app.dependency_overrides.pop(get_google_client, None)
        settings.google_client_id = settings.google_client_secret = ""


def test_google_signup_stays_off_by_default(settings):
    from app.core.config import Settings
    assert Settings.model_fields["google_auto_create"].default is False and settings.google_auto_create is False


# ------------------------------------------------------------------------------------------------ atomic + concurrent
def _state(db_factory, email):
    with db_factory() as db:
        u = db.query(User).filter_by(email=email).one()
        return u.role, bool(u.is_active)


def test_a_combined_role_and_status_change_is_all_or_nothing(client, people, make_user, settings, db_factory):
    """One PATCH carrying both fields: when the rule rejects it, neither field is saved and nothing is audited; when
    it passes, both are saved, the sessions are revoked and both audit rows are written — in one transaction."""
    make_user(OTHER, role="admin")
    csrf = login(client, ADMIN)
    me, other_id, analyst_id = ids(client)[ADMIN], ids(client)[OTHER], ids(client)[ANALYST]
    # rejected: on yourself (role part would be a no-op, the status part is forbidden) → nothing saved
    r = client.patch(f"/users/{me}", headers=csrf, json={"role": "admin", "is_active": False})
    assert r.status_code == 409 and _state(db_factory, ADMIN) == ("admin", True)
    # rejected: demote + deactivate the last active administrator from the other admin's seat → nothing saved
    assert client.patch(f"/users/{other_id}", headers=csrf, json={"is_active": False}).status_code == 200   # OTHER off → ADMIN is last
    other = other_client(settings, db_factory)
    assert client.patch(f"/users/{other_id}", headers=csrf, json={"is_active": True}).status_code == 200
    ocsrf = login(other, OTHER)
    assert other.patch(f"/users/{other_id}", headers=ocsrf, json={"role": "analyst", "is_active": False}).status_code == 409   # self
    assert client.patch(f"/users/{other_id}", headers=csrf, json={"is_active": False}).status_code == 200    # ADMIN last again
    assert other.get("/auth/me").status_code == 401                                                            # OTHER signed out
    with db_factory() as db:
        before = db.query(AuditLog).filter(AuditLog.action.like("user_%")).count()
    # ADMIN is the last active admin: a combined demote+deactivate of ADMIN must fail as a whole (needs another admin's seat,
    # so exercise the service directly as a hypothetical second administrator)
    from app.services import user_admin
    with db_factory() as db:
        actor = db.query(User).filter_by(email=OTHER).one(); target = db.query(User).filter_by(email=ADMIN).one()
        with pytest.raises(user_admin.AdminError, match="last active administrator"):
            user_admin.update_user(db, actor, target, role="analyst", active=False)
    assert _state(db_factory, ADMIN) == ("admin", True)
    with db_factory() as db:
        assert db.query(AuditLog).filter(AuditLog.action.like("user_%")).count() == before
    # accepted: promote + deactivate the analyst in one request
    browser = other_client(settings, db_factory); login(browser, ANALYST)
    r = client.patch(f"/users/{analyst_id}", headers=csrf, json={"role": "admin", "is_active": False})
    assert r.status_code == 200 and (r.json()["role"], r.json()["is_active"]) == ("admin", False)
    assert _state(db_factory, ANALYST) == ("admin", False)
    assert browser.get("/auth/me").status_code == 401
    with db_factory() as db:
        new = db.query(AuditLog).filter(AuditLog.action.like("user_%")).order_by(AuditLog.id).all()[before:]
        assert [(a.action, a.details) for a in new] == [("user_role_changed", {"from": "analyst", "to": "admin"}),
                                                        ("user_deactivated", {"sessions_revoked": 1})]


def test_a_failure_after_the_row_update_rolls_everything_back(client, people, make_user, db_factory, monkeypatch):
    """Simulate a crash while revoking sessions: the role/status change made a moment earlier in the same
    transaction must not survive."""
    make_user(OTHER, role="admin")
    from app.services import user_admin
    real_execute = None
    def boom(db):
        nonlocal real_execute
        real_execute = db.execute
        def execute(stmt, *a, **k):
            if getattr(getattr(stmt, "table", None), "name", "") == "sessions":
                raise RuntimeError("disk full")
            return real_execute(stmt, *a, **k)
        db.execute = execute
    monkeypatch.setattr(user_admin, "_before_write", boom)
    with db_factory() as db:
        actor = db.query(User).filter_by(email=ADMIN).one(); target = db.query(User).filter_by(email=OTHER).one()
        with pytest.raises(RuntimeError, match="disk full"):
            user_admin.update_user(db, actor, target, role="analyst", active=False)
    assert _state(db_factory, OTHER) == ("admin", True)
    with db_factory() as db:
        assert db.query(AuditLog).filter(AuditLog.action.like("user_%")).count() == 0


def test_two_admins_removing_each_other_at_the_same_instant_leaves_one_admin(client, people, make_user, db_factory, monkeypatch):
    """Both administrators decide (count = 2) and reach the write at the same moment. The database evaluates the
    last-admin condition inside each UPDATE, one at a time, so exactly one succeeds and one active admin remains."""
    import threading
    make_user(OTHER, role="admin")
    from app.services import user_admin
    gate = threading.Barrier(2, timeout=10)
    monkeypatch.setattr(user_admin, "_before_write", lambda db: gate.wait())
    results: dict[str, str] = {}

    def demote(actor_email, target_email):
        with db_factory() as db:
            actor = db.query(User).filter_by(email=actor_email).one(); target = db.query(User).filter_by(email=target_email).one()
            try:
                user_admin.update_user(db, actor, target, role="analyst")
                results[actor_email] = "ok"
            except user_admin.AdminError as exc:
                results[actor_email] = str(exc)

    threads = [threading.Thread(target=demote, args=(ADMIN, OTHER)), threading.Thread(target=demote, args=(OTHER, ADMIN))]
    for t in threads: t.start()
    for t in threads: t.join(timeout=20)
    assert sorted(v == "ok" for v in results.values()) == [False, True], results
    refused = next(v for v in results.values() if v != "ok")
    assert "last active administrator" in refused or "just changed by another administrator" in refused
    with db_factory() as db:
        assert db.query(User).filter_by(role="admin", is_active=True).count() == 1
        assert db.query(AuditLog).filter_by(action="user_role_changed").count() == 1


def test_a_stale_view_cannot_remove_the_last_admin(client, people, make_user, db_factory):
    """Interleaved sessions without threads: admin B loads the page while A is still an admin; A then demotes B;
    B's request to demote A (from the stale page) is refused and A stays an administrator."""
    make_user(OTHER, role="admin")
    from app.services import user_admin
    db_b = db_factory()
    actor_b = db_b.query(User).filter_by(email=OTHER).one(); target_a = db_b.query(User).filter_by(email=ADMIN).one()
    with db_factory() as db_a:
        actor_a = db_a.query(User).filter_by(email=ADMIN).one(); target_b = db_a.query(User).filter_by(email=OTHER).one()
        user_admin.update_user(db_a, actor_a, target_b, role="analyst")
    with pytest.raises(user_admin.AdminError, match="last active administrator"):
        user_admin.update_user(db_b, actor_b, target_a, role="analyst")
    db_b.close()
    assert _state(db_factory, ADMIN) == ("admin", True) and _state(db_factory, OTHER) == ("analyst", True)


def test_a_concurrent_change_to_the_same_row_is_reported_not_overwritten(client, people, make_user, db_factory):
    """A deactivates the analyst while B, looking at a stale row, promotes them: B is told to reload; A's change stands."""
    make_user(OTHER, role="admin")
    from app.services import user_admin
    db_b = db_factory()
    actor_b = db_b.query(User).filter_by(email=OTHER).one(); stale = db_b.query(User).filter_by(email=ANALYST).one()
    with db_factory() as db_a:
        actor_a = db_a.query(User).filter_by(email=ADMIN).one(); target = db_a.query(User).filter_by(email=ANALYST).one()
        user_admin.update_user(db_a, actor_a, target, active=False)
    with pytest.raises(user_admin.AdminError, match="just changed by another administrator"):
        user_admin.update_user(db_b, actor_b, stale, role="admin")
    db_b.close()
    assert _state(db_factory, ANALYST) == ("analyst", False)
