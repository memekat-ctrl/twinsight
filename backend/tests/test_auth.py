"""Sign-in, sessions, lockout, CSRF and audit tests."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.security import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, hash_token
from app.core.time import utcnow
from app.models import AuditLog, User, UserSession
from app.services.users import UserError, create_user
from tests.conftest import PASSWORD


def login(client, email="analyst@example.com", password=PASSWORD):
    return client.post("/auth/login", json={"email": email, "password": password})


def test_password_is_stored_only_as_argon2id_hash(make_user, db_factory):
    make_user()
    stored = db_factory().scalar(select(User)).password_hash
    assert stored.startswith("$argon2id$")
    assert PASSWORD not in stored


def test_login_sets_secure_cookies_and_me_works(client, make_user):
    make_user()
    response = login(client)
    assert response.status_code == 200
    cookies = response.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith(SESSION_COOKIE + "="))
    csrf_cookie = next(c for c in cookies if c.startswith(CSRF_COOKIE + "="))
    for flag in ("HttpOnly", "Secure", "SameSite=strict"):
        assert flag.lower() in session_cookie.lower()
    assert "httponly" not in csrf_cookie.lower()  # the frontend must be able to read it
    me = client.get("/auth/me")
    assert me.status_code == 200 and me.json()["email"] == "analyst@example.com"


def test_database_stores_token_hash_not_token(client, make_user, db_factory):
    make_user()
    login(client)
    token = client.cookies.get(SESSION_COOKIE)
    stored = db_factory().scalar(select(UserSession)).token_hash
    assert stored == hash_token(token) and stored != token


def test_wrong_password_and_unknown_email_give_the_same_answer(client, make_user):
    make_user()
    wrong = login(client, password="wrong password here")
    unknown = login(client, email="nobody@example.com")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_email_is_case_insensitive(client, make_user):
    make_user()
    assert login(client, email="  Analyst@Example.COM ").status_code == 200


def test_lockout_blocks_even_the_right_password_then_expires(client, make_user, db_factory):
    make_user()
    for _ in range(5):
        assert login(client, password="wrong password here").status_code == 401
    assert login(client).status_code == 401  # locked, correct password refused

    db = db_factory()
    user = db.scalar(select(User))
    assert user.locked_until is not None
    user.locked_until = utcnow() - timedelta(seconds=1)  # time passes
    db.commit()
    assert login(client).status_code == 200
    db.refresh(user)
    assert user.failed_attempts == 0 and user.locked_until is None


def test_logout_requires_csrf_token(client, make_user):
    make_user()
    login(client)
    assert client.post("/auth/logout").status_code == 403
    assert client.post("/auth/logout", headers={CSRF_HEADER: "wrong"}).status_code == 403
    assert client.get("/auth/me").status_code == 200  # still signed in


def test_logout_revokes_the_session(client, make_user, db_factory):
    make_user()
    login(client)
    token = client.cookies.get(SESSION_COOKIE)
    csrf = client.cookies.get(CSRF_COOKIE)
    assert client.post("/auth/logout", headers={CSRF_HEADER: csrf}).status_code == 204
    assert db_factory().scalar(select(UserSession)).revoked_at is not None
    # Even replaying the old token fails afterwards.
    client.cookies.set(SESSION_COOKIE, token)
    assert client.get("/auth/me").status_code == 401


def test_expired_session_is_refused(client, make_user, db_factory):
    make_user()
    login(client)
    db = db_factory()
    session = db.scalar(select(UserSession))
    session.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert client.get("/auth/me").status_code == 401


def test_deactivated_user_is_refused(client, make_user, db_factory):
    make_user()
    login(client)
    db = db_factory()
    db.scalar(select(User)).is_active = False
    db.commit()
    assert client.get("/auth/me").status_code == 401
    assert login(client).status_code == 401


def test_not_signed_in_is_refused(client):
    assert client.get("/auth/me").status_code == 401


def test_audit_log_records_events_without_secrets(client, make_user, db_factory):
    make_user()
    login(client, password="wrong password here")
    login(client)
    client.post("/auth/logout", headers={CSRF_HEADER: client.cookies.get(CSRF_COOKIE)})
    rows = db_factory().scalars(select(AuditLog).order_by(AuditLog.id)).all()
    assert [r.action for r in rows] == ["login_failed", "login", "logout"]
    text = " ".join(str(r.details) + str(r.client_ip) for r in rows)
    assert PASSWORD not in text and "wrong password" not in text


@pytest.mark.parametrize("email,password,role,message", [
    ("not-an-email", PASSWORD, "analyst", "valid email"),
    ("a@example.com", "short", "analyst", "at least"),
    ("a@example.com", PASSWORD, "superuser", "Role must be"),
])
def test_create_user_rejects_bad_input(db_factory, settings, email, password, role, message):
    with pytest.raises(UserError, match=message):
        create_user(db_factory(), settings, email, password, role)


def test_create_user_rejects_duplicates(db_factory, settings, make_user):
    make_user()
    with pytest.raises(UserError, match="already exists"):
        create_user(db_factory(), settings, "ANALYST@example.com", PASSWORD, "analyst")
