"""Sign in with Google (6 Dec 2026). A signed-in TwinSight user connects a Google account; that Google account then
signs into the same TwinSight account with the same role. New Google users become analysts, and the callback is
authenticated by a single-use server-side state, and every failure sends the browser back with a short error code.
Google itself is replaced by a fake token-endpoint client; the ID-token checks run on real (unsigned) JWTs."""
import base64
import json
import time
from urllib.parse import parse_qs, urlparse

import pytest

from app.api.google_auth import get_google_client
from app.core.security import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from app.main import app
from app.models import AuditLog, OAuthState, User, UserIdentity
from app.services import google_oauth
from tests.conftest import PASSWORD

CLIENT_ID = "123-test.apps.googleusercontent.com"


def jwt(claims: dict) -> str:
    seg = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{seg({'alg': 'RS256', 'kid': 'x'})}.{seg(claims)}.signature"


def claims(sub="g-1001", email="maria@gmail.com", nonce=None, **extra) -> dict:
    base = {"iss": "https://accounts.google.com", "aud": CLIENT_ID, "sub": sub, "email": email, "email_verified": True,
            "exp": int(time.time()) + 3600, "iat": int(time.time())}
    if nonce is not None:
        base["nonce"] = nonce
    return {**base, **extra}


class FakeGoogle:
    """Answers the code exchange with an ID token whose nonce is the one the app generated (read from the state)."""
    def __init__(self, db_factory, **overrides):
        self.db_factory = db_factory
        self.overrides = overrides
        self.calls = []
        self.fail = None

    def exchange(self, code, verifier, redirect_uri):
        self.calls.append({"code": code, "verifier": verifier, "redirect_uri": redirect_uri})
        if self.fail:
            raise google_oauth.GoogleError(*self.fail)
        db = self.db_factory()
        flow = db.query(OAuthState).order_by(OAuthState.id.desc()).first()
        nonce = self.overrides.pop("nonce", flow.nonce)
        return {"id_token": jwt(claims(nonce=nonce, **self.overrides)), "access_token": "at", "token_type": "Bearer"}


@pytest.fixture
def google(settings, db_factory):
    settings.google_client_id = CLIENT_ID
    settings.google_client_secret = "shh"
    settings.public_base_url = "http://127.0.0.1:8080"
    settings.google_auto_create = True          # demo mode for the existing first-login tests; the default is False
    holder = {"fake": FakeGoogle(db_factory)}
    app.dependency_overrides[get_google_client] = lambda: holder["fake"]
    yield holder
    app.dependency_overrides.pop(get_google_client, None)
    settings.google_client_id = settings.google_client_secret = ""
    settings.google_auto_create = False


def sign_in(client, email="analyst@example.com"):
    r = client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200
    return r


def start(client, mode):
    r = client.get(f"/auth/google/start?mode={mode}", follow_redirects=False)
    assert r.status_code == 302, r.text
    q = parse_qs(urlparse(r.headers["location"]).query)
    return r.headers["location"], q["state"][0]


def callback(client, state, code="code-1", **params):
    return client.get("/auth/google/callback", params={"state": state, "code": code, **params}, follow_redirects=False)


def location(r):
    assert r.status_code == 303, (r.status_code, r.text)
    return r.headers["location"]


# ------------------------------------------------------------------------------------------------ off / on
def test_feature_is_off_until_configured(client):
    assert client.get("/auth/google/config").json() == {"enabled": False, "redirect_uri": None, "auto_create": False}
    assert client.get("/auth/google/start?mode=login", follow_redirects=False).status_code == 404
    assert client.get("/auth/google/callback?state=x&code=y", follow_redirects=False).status_code == 404


def test_start_builds_the_google_authorize_url_with_pkce_state_and_nonce(client, google):
    assert client.get("/auth/google/config").json() == {"enabled": True, "redirect_uri": "http://127.0.0.1:8080/api/auth/google/callback",
                                                        "auto_create": True}
    url, state = start(client, "login")
    parsed = urlparse(url); q = parse_qs(parsed.query)
    assert parsed.scheme == "https" and parsed.netloc == "accounts.google.com" and parsed.path == "/o/oauth2/v2/auth"
    assert q["client_id"] == [CLIENT_ID] and q["redirect_uri"] == ["http://127.0.0.1:8080/api/auth/google/callback"]
    assert q["response_type"] == ["code"] and q["scope"] == ["openid email"] and q["code_challenge_method"] == ["S256"]
    assert q["prompt"] == ["select_account"] and len(state) >= 32 and len(q["nonce"][0]) >= 32
    assert "client_secret" not in url and "shh" not in url


def test_linking_needs_a_password_session_first(client, google, make_user):
    make_user()
    assert client.get("/auth/google/start?mode=link", follow_redirects=False).status_code == 401
    sign_in(client)
    assert client.get("/auth/google/start?mode=link", follow_redirects=False).status_code == 302


# ------------------------------------------------------------------------------------------------ link, then sign in
def test_connect_google_then_sign_in_with_it_into_the_same_account_and_role(client, google, make_user, db_factory):
    user = make_user("admin@example.com", role="admin")
    sign_in(client, "admin@example.com")
    _, state = start(client, "link")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/?google=linked"
    db = db_factory()
    [identity] = db.query(UserIdentity).all()
    assert (identity.user_id, identity.provider, identity.subject, identity.email) == (user.id, "google", "g-1001", "maria@gmail.com")
    assert client.get("/auth/google/link").json() == {"enabled": True, "linked": True, "email": "maria@gmail.com", "linked_at": identity.linked_at.isoformat()}
    exchange = google["fake"].calls[-1]
    assert exchange["redirect_uri"] == "http://127.0.0.1:8080/api/auth/google/callback" and exchange["verifier"]

    # a fresh browser: sign in with Google only
    client.cookies.clear()
    assert client.get("/auth/me").status_code == 401
    _, state = start(client, "login")
    r = callback(client, state)
    assert location(r) == "http://127.0.0.1:8080/"
    cookies = r.headers.get_list("set-cookie")
    assert any(c.startswith(SESSION_COOKIE + "=") and "HttpOnly" in c and "SameSite=strict" in c and "Secure" in c for c in cookies)
    assert any(c.startswith(CSRF_COOKIE + "=") and "HttpOnly" not in c for c in cookies)
    me = client.get("/auth/me").json()
    assert me == {"id": user.id, "email": "admin@example.com", "role": "admin"}
    # the session is an ordinary TwinSight session: CSRF-protected actions work and sign-out works
    csrf = client.cookies.get(CSRF_COOKIE)
    assert client.post("/auth/logout", headers={CSRF_HEADER: csrf}).status_code == 204
    assert client.get("/auth/me").status_code == 401
    actions = [(a.action, a.details) for a in db_factory().query(AuditLog).order_by(AuditLog.id).all()]
    assert ("google_linked", None) in actions and ("login", {"method": "google"}) in actions and ("login", {"method": "password"}) in actions


def test_an_analyst_keeps_the_analyst_role_when_signing_in_with_google(client, google, make_user):
    make_user("a@example.com", role="analyst")
    sign_in(client, "a@example.com")
    _, state = start(client, "link"); callback(client, state)
    client.cookies.clear()
    _, state = start(client, "login"); callback(client, state)
    assert client.get("/auth/me").json()["role"] == "analyst"


def test_first_google_login_creates_analyst_and_second_login_reuses_account(client, google):
    _, state = start(client, "login")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/"
    account = client.get("/auth/me").json()
    assert account["email"] == "maria@gmail.com"
    assert account["role"] == "analyst"
    assert client.get("/auth/google/link").json()["can_disconnect"] is False
    csrf = client.cookies.get(CSRF_COOKIE)
    assert client.delete("/auth/google/link", headers={CSRF_HEADER: csrf}).status_code == 409
    client.cookies.clear()
    _, state = start(client, "login")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/"
    assert client.get("/auth/me").json()["id"] == account["id"]


def test_operator_can_add_first_password_to_google_account(client, google, db_factory, settings, monkeypatch):
    from app import cli

    _, state = start(client, "login")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/"
    account = client.get("/auth/me").json()
    client.cookies.clear()
    assert client.post("/auth/login", json={"email": account["email"], "password": PASSWORD}).status_code == 401

    with db_factory() as db:
        engine = db.get_bind()
    monkeypatch.setattr(cli, "get_engine", lambda: engine)
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: PASSWORD)
    args = ["set-initial-password", "--email", account["email"]]
    assert cli.main(args) == 0
    assert cli.main(args) == 1

    assert sign_in(client, account["email"]).status_code == 200
    user = client.get("/auth/me").json()
    assert user["id"] == account["id"]
    assert user["role"] == account["role"] == "analyst"
    client.cookies.clear()
    _, state = start(client, "login")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/"
    assert client.get("/auth/me").json()["id"] == account["id"]


def test_google_cannot_sign_in_to_an_existing_admin_by_email(client, google, make_user):
    make_user(email="maria@gmail.com", role="admin")
    _, state = start(client, "login")
    response = callback(client, state)
    assert location(response).endswith("error=google_email_in_use")
    assert client.get("/auth/me").status_code == 401


# ------------------------------------------------------------------------------------------------ state
def test_state_is_single_use_must_exist_and_expires(client, google, make_user, db_factory, settings):
    make_user()
    _, state = start(client, "login")
    callback(client, state)                                                        # used (not linked → error page, but consumed)
    assert location(callback(client, state)) == "http://127.0.0.1:8080/login?error=google_state"
    assert location(callback(client, "not-a-state")) == "http://127.0.0.1:8080/login?error=google_state"
    assert location(client.get("/auth/google/callback?code=x", follow_redirects=False)) == "http://127.0.0.1:8080/login?error=google_state"
    settings.google_state_minutes = 0
    try:
        _, state = start(client, "login")
    finally:
        settings.google_state_minutes = 10
    assert location(callback(client, state)).endswith("error=google_state")
    assert google["fake"].calls and len(google["fake"].calls) == 1              # the invalid states never reached Google


def test_the_user_cancelling_at_google_comes_back_with_a_plain_message(client, google, make_user):
    make_user()
    _, state = start(client, "login")
    r = client.get("/auth/google/callback", params={"state": state, "error": "access_denied"}, follow_redirects=False)
    assert location(r) == "http://127.0.0.1:8080/login?error=google_denied" and google["fake"].calls == []
    sign_in(client)
    _, state = start(client, "link")
    r = client.get("/auth/google/callback", params={"state": state, "error": "access_denied"}, follow_redirects=False)
    assert location(r) == "http://127.0.0.1:8080/?error=google_denied"        # link mode returns to the app, still signed in


# ------------------------------------------------------------------------------------------------ ID token checks
@pytest.mark.parametrize("override, code", [
    ({"nonce": "wrong-nonce"}, "google_token"),
    ({"aud": "someone-else.apps.googleusercontent.com"}, "google_token"),
    ({"iss": "https://evil.example"}, "google_token"),
    ({"exp": int(time.time()) - 3600}, "google_token"),
    ({"sub": ""}, "google_token"),
    ({"email_verified": False}, "google_unverified"),
])
def test_a_bad_id_token_is_refused_without_a_session(client, google, make_user, db_factory, override, code):
    make_user()
    google["fake"] = FakeGoogle(db_factory, **override)
    _, state = start(client, "login")
    r = callback(client, state)
    assert location(r) == f"http://127.0.0.1:8080/login?error={code}"
    assert client.get("/auth/me").status_code == 401
    reasons = [a.details.get("reason") for a in db_factory().query(AuditLog).filter_by(action="google_failed").all()]
    assert reasons and reasons[-1] in ("id_token_invalid", "email_unverified")


def test_token_exchange_failure_is_reported_as_such(client, google, make_user):
    make_user()
    google["fake"].fail = ("token_exchange_failed", "token endpoint answered 400")
    _, state = start(client, "login")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/login?error=google_exchange"


def test_claim_validation_unit():
    ok = google_oauth.validate_claims(claims(nonce="n1"), CLIENT_ID, "n1")
    assert (ok.subject, ok.email, ok.email_verified) == ("g-1001", "maria@gmail.com", True)
    assert google_oauth.validate_claims(claims(nonce="n1", aud=[CLIENT_ID, "other"]), CLIENT_ID, "n1").subject == "g-1001"
    with pytest.raises(google_oauth.GoogleError):
        google_oauth.validate_claims(claims(nonce="n1"), CLIENT_ID, "")
    with pytest.raises(google_oauth.GoogleError):
        google_oauth.id_token_claims("not.a.jwt.at.all")
    assert google_oauth.challenge("abc") == "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
    url = google_oauth.authorize_url(CLIENT_ID, "http://127.0.0.1:8080/api/auth/google/callback", "s", "n", "v")
    assert "code_challenge=" in url and "code_challenge_method=S256" in url and "scope=openid+email" in url


# ------------------------------------------------------------------------------------------------ link conflicts and unlink
def test_one_google_account_links_to_one_twinsight_account_and_vice_versa(client, google, make_user, db_factory):
    make_user("first@example.com"); make_user("second@example.com")
    sign_in(client, "first@example.com")
    _, state = start(client, "link"); callback(client, state)
    # relinking the same Google account to the same user is a no-op success
    _, state = start(client, "link")
    assert location(callback(client, state)).endswith("/?google=linked") and db_factory().query(UserIdentity).count() == 1
    # a second Google account for the same user is refused
    google["fake"] = FakeGoogle(db_factory, sub="g-2002", email="other@gmail.com")
    _, state = start(client, "link")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/?error=google_already_linked"
    # the first Google account cannot be attached to another TwinSight user
    client.cookies.clear(); sign_in(client, "second@example.com")
    google["fake"] = FakeGoogle(db_factory)
    _, state = start(client, "link")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/?error=google_linked_elsewhere"
    assert db_factory().query(UserIdentity).count() == 1


def test_disconnecting_needs_csrf_and_then_google_sign_in_stops_working(client, google, make_user):
    make_user(email="maria@gmail.com")
    sign_in(client, "maria@gmail.com")
    _, state = start(client, "link"); callback(client, state)
    assert client.delete("/auth/google/link").status_code == 403                 # no CSRF header
    assert client.delete("/auth/google/link", headers={CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}).status_code == 204
    assert client.get("/auth/google/link").json()["linked"] is False
    assert client.delete("/auth/google/link", headers={CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}).status_code == 404
    client.cookies.clear()
    _, state = start(client, "login")
    assert location(callback(client, state)).endswith("error=google_email_in_use")


def test_locked_or_deactivated_accounts_cannot_use_google_to_get_in(client, google, make_user, db_factory):
    from datetime import timedelta
    from app.core.time import utcnow
    from app.models import User
    user = make_user()
    sign_in(client)
    _, state = start(client, "link"); callback(client, state)
    client.cookies.clear()
    db = db_factory(); row = db.get(User, user.id); row.locked_until = utcnow() + timedelta(minutes=15); db.commit()
    _, state = start(client, "login")
    assert location(callback(client, state)).endswith("error=google_locked")
    db = db_factory(); row = db.get(User, user.id); row.locked_until = None; row.is_active = False; db.commit()
    _, state = start(client, "login")
    assert location(callback(client, state)).endswith("error=google_not_linked") and client.get("/auth/me").status_code == 401


# ------------------------------------------------------------------------------------------------ browser binding
from app.api.google_auth import TX_COOKIE


def test_start_sets_a_short_lived_httponly_lax_transaction_cookie_and_the_session_cookie_stays_strict(client, google, make_user):
    make_user()
    r = client.get("/auth/google/start?mode=login", follow_redirects=False)
    [tx] = [c for c in r.headers.get_list("set-cookie") if c.startswith(TX_COOKIE + "=")]
    assert "HttpOnly" in tx and "SameSite=lax" in tx and "Secure" in tx and "Max-Age=600" in tx and "Path=/" in tx
    sign_in(client)
    _, state = start(client, "link"); callback(client, state)
    client.cookies.clear()
    _, state = start(client, "login")
    r = callback(client, state)
    cookies = r.headers.get_list("set-cookie")
    assert any(c.startswith(SESSION_COOKIE + "=") and "SameSite=strict" in c for c in cookies)      # unchanged
    assert any(c.startswith(TX_COOKIE + "=") and ("Max-Age=0" in c or "expires=" in c.lower()) for c in cookies)   # cleared


@pytest.mark.parametrize("mode", ["login", "link"])
def test_a_callback_without_the_transaction_cookie_is_refused(client, google, make_user, db_factory, mode):
    make_user()
    sign_in(client)
    if mode == "login":
        _, state = start(client, "link"); callback(client, state)                 # make Google sign-in possible at all
    _, state = start(client, mode)
    client.cookies.delete(TX_COOKIE)                                               # another browser, or the cookie expired
    r = callback(client, state)
    assert location(r) == "http://127.0.0.1:8080/login?error=google_browser"
    assert len(google["fake"].calls) == (1 if mode == "login" else 0)              # Google was not asked for this callback
    assert db_factory().query(UserIdentity).count() == (1 if mode == "login" else 0)
    reasons = [a.details.get("reason") for a in db_factory().query(AuditLog).filter_by(action="google_failed").all()]
    assert reasons[-1] == "browser_cookie_missing"
    assert location(callback(client, state)).endswith("error=google_state")       # the state was spent anyway


@pytest.mark.parametrize("mode", ["login", "link"])
def test_a_callback_with_someone_elses_transaction_cookie_is_refused(client, google, make_user, db_factory, mode):
    make_user()
    sign_in(client)
    if mode == "login":
        _, state = start(client, "link"); callback(client, state); client.cookies.clear()
    _, state = start(client, mode)
    client.cookies.set(TX_COOKIE, "forged-or-from-another-flow")
    r = callback(client, state)
    assert location(r) == "http://127.0.0.1:8080/login?error=google_browser"
    assert client.get("/auth/me").status_code == (200 if mode == "link" else 401)   # link mode: still just password-signed-in; login: no session
    reasons = [a.details.get("reason") for a in db_factory().query(AuditLog).filter_by(action="google_failed").all()]
    assert reasons[-1] == "browser_mismatch"


def test_two_flows_in_one_browser_each_bind_to_their_own_state(client, google, make_user):
    """Starting again replaces the transaction cookie, so only the latest flow can complete; the earlier state fails the
    binding check rather than being usable from a stale tab."""
    make_user()
    sign_in(client)
    _, first = start(client, "link")
    _, second = start(client, "link")
    assert location(callback(client, first)).endswith("error=google_browser")
    assert location(callback(client, second)).endswith("/?google=linked")


# ------------------------------------------------------------------------------------------------ auto-create switch
def test_the_default_is_no_automatic_accounts(settings):
    from app.core.config import Settings
    assert Settings.model_fields["google_auto_create"].default is False


def test_company_mode_turns_an_unknown_google_account_away_without_creating_anything(client, google, settings, db_factory):
    settings.google_auto_create = False
    assert client.get("/auth/google/config").json()["auto_create"] is False
    _, state = start(client, "login")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/login?error=google_no_account"
    assert client.get("/auth/me").status_code == 401
    assert db_factory().query(User).count() == 0 and db_factory().query(UserIdentity).count() == 0
    reasons = [a.details.get("reason") for a in db_factory().query(AuditLog).filter_by(action="google_failed").all()]
    assert reasons[-1] == "no_account"


def test_company_mode_still_lets_admin_created_accounts_connect_google_and_sign_in_with_it(client, google, settings, make_user):
    settings.google_auto_create = False
    make_user(role="admin")
    sign_in(client)
    _, state = start(client, "link")
    assert location(callback(client, state)).endswith("/?google=linked")
    client.cookies.clear()
    _, state = start(client, "login")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/"
    assert client.get("/auth/me").json()["role"] == "admin"


def test_demo_mode_is_reported_to_the_login_page_and_creates_an_analyst(client, google, settings, db_factory):
    settings.google_auto_create = True
    assert client.get("/auth/google/config").json()["auto_create"] is True
    _, state = start(client, "login")
    assert location(callback(client, state)) == "http://127.0.0.1:8080/"
    assert client.get("/auth/me").json()["role"] == "analyst"
    assert db_factory().query(User).count() == 1
