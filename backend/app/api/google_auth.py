"""Sign in with Google, alongside email/password.

Two flows share the same start/callback endpoints:
  link   — a signed-in user connects their Google account to their existing TwinSight account
  login  — signs into a linked TwinSight account or creates an Analyst account on the first visit

Existing password accounts must connect Google from the account menu. The callback is a cross-site navigation from Google, so it carries no session cookie (SameSite=Strict)
and no CSRF header. Two things authenticate it: the single-use `state` (bound server-side to mode, user and PKCE
verifier) and a short-lived HttpOnly SameSite=Lax transaction cookie set on the browser that started the flow — Lax
cookies travel on the top-level navigation back from Google, so the callback is accepted only in that same browser.
"""
from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.auth import _client_ip, start_session
from app.api.deps import get_current_session, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.security import SESSION_COOKIE, hash_token, new_token, tokens_match
from app.core.time import utcnow
from app.models import OAuthState, User, UserIdentity
from app.services import audit
from app.services.users import normalise_email
from app.services.google_oauth import (CodeExchanger, GoogleError, GoogleTokenClient, authorize_url, id_token_claims,
                                       new_verifier, validate_claims)

router = APIRouter(prefix="/auth/google", tags=["auth"])
PROVIDER = "google"
TX_COOKIE = "twinsight_oauth"      # binds start and callback to one browser; HttpOnly, SameSite=Lax, minutes-lived


def get_google_client(settings: Settings = Depends(get_settings)) -> CodeExchanger:
    """The token-endpoint client; tests override this dependency with a fake."""
    return GoogleTokenClient(settings.google_client_id, settings.google_client_secret)


def _enabled(settings: Settings) -> bool:
    return bool(settings.google_client_id and settings.google_client_secret)


def _redirect_uri(settings: Settings) -> str:
    return settings.public_base_url.rstrip("/") + settings.google_redirect_path


def _to_app(settings: Settings, path: str, **params: str) -> RedirectResponse:
    url = settings.public_base_url.rstrip("/") + path
    if params:
        url += ("&" if "?" in url else "?") + urlencode(params)
    return RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)


def _finish(response: Response, settings: Settings) -> Response:
    """The transaction is over (success or not): the browser-binding cookie is removed."""
    response.delete_cookie(TX_COOKIE, path="/")
    return response


@router.get("/config")
def config(settings: Settings = Depends(get_settings)) -> dict:
    """Whether the Google button should be shown. Never exposes the secret; the client id is public by design."""
    return {"enabled": _enabled(settings), "redirect_uri": _redirect_uri(settings) if _enabled(settings) else None,
            "auto_create": bool(_enabled(settings) and settings.google_auto_create)}


@router.get("/start")
def start(request: Request, mode: str = Query(pattern="^(login|link)$"), db: Session = Depends(get_db),
          settings: Settings = Depends(get_settings)) -> RedirectResponse:
    if not _enabled(settings):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Sign in with Google is not configured on this server.")
    user_id = None
    if mode == "link":
        # linking needs the current session: the Google account is attached to whoever is signed in now
        try:
            user_id = get_current_session(db, request.cookies.get(SESSION_COOKIE)).user_id
        except HTTPException:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in with your password first, then connect Google.")
    state, nonce, verifier, tx = new_token(), new_token(), new_verifier(), new_token()
    db.add(OAuthState(state_hash=hash_token(state), browser_hash=hash_token(tx), provider=PROVIDER, mode=mode, user_id=user_id,
                      code_verifier=verifier, nonce=nonce, expires_at=utcnow() + timedelta(minutes=settings.google_state_minutes)))
    db.commit()
    audit.record(db, "google_start", user_id=user_id, client_ip=_client_ip(request), details={"mode": mode})
    response = RedirectResponse(authorize_url(settings.google_client_id, _redirect_uri(settings), state, nonce, verifier),
                                status_code=status.HTTP_302_FOUND)
    # Lax (not Strict): it must accompany the top-level GET back from accounts.google.com. HttpOnly: no script reads it.
    response.set_cookie(TX_COOKIE, tx, max_age=settings.google_state_minutes * 60, httponly=True,
                        secure=settings.cookie_secure, samesite="lax", path="/")
    return response


def _consume_state(db: Session, state: str | None, tx: str | None) -> tuple[OAuthState | None, str]:
    """The flow for this callback, or (None, reason). The state is spent on first sight, whatever happens next; the
    browser binding is checked against the transaction cookie set at start."""
    if not state:
        return None, "state_missing"
    row = db.query(OAuthState).filter_by(state_hash=hash_token(state), provider=PROVIDER).first()
    if row is None:
        return None, "state_unknown"
    if row.used_at is not None:
        return None, "state_reused"
    row.used_at = utcnow()
    db.commit()
    if row.expires_at < utcnow():
        return None, "state_expired"
    if not tx:
        return None, "browser_cookie_missing"
    if not tokens_match(hash_token(tx), row.browser_hash):
        return None, "browser_mismatch"
    return row, ""


@router.get("/callback")
def callback(request: Request, state: str | None = None, code: str | None = None, error: str | None = None,
             db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
             google: CodeExchanger = Depends(get_google_client)) -> Response:
    if not _enabled(settings):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Sign in with Google is not configured on this server.")
    flow, reason = _consume_state(db, state, request.cookies.get(TX_COOKIE))
    if flow is None:
        audit.record(db, "google_failed", client_ip=_client_ip(request), details={"reason": reason})
        # the cookie is left alone: it may belong to a live flow in another tab of this browser
        return _to_app(settings, "/login", error="google_browser" if reason.startswith("browser") else "google_state")
    back = "/" if flow.mode == "link" else "/login"
    if error or not code:
        audit.record(db, "google_failed", user_id=flow.user_id, client_ip=_client_ip(request), details={"reason": error or "no_code", "mode": flow.mode})
        return _finish(_to_app(settings, back, error="google_denied"), settings)
    try:
        tokens = google.exchange(code, flow.code_verifier, _redirect_uri(settings))
        identity = validate_claims(id_token_claims(tokens["id_token"]), settings.google_client_id, flow.nonce)
    except GoogleError as exc:
        audit.record(db, "google_failed", user_id=flow.user_id, client_ip=_client_ip(request), details={"reason": exc.code, "detail": exc.detail[:200], "mode": flow.mode})
        return _finish(_to_app(settings, back, error="google_" + ("exchange" if exc.code == "token_exchange_failed" else "token")), settings)
    if not identity.email_verified:
        audit.record(db, "google_failed", user_id=flow.user_id, client_ip=_client_ip(request), details={"reason": "email_unverified", "mode": flow.mode})
        return _finish(_to_app(settings, back, error="google_unverified"), settings)

    existing = db.query(UserIdentity).filter_by(provider=PROVIDER, subject=identity.subject).first()
    if flow.mode == "link":
        user = db.get(User, flow.user_id)
        if user is None or not user.is_active:
            return _finish(_to_app(settings, "/login", error="google_state"), settings)
        if existing is not None and existing.user_id != user.id:
            audit.record(db, "google_link_refused", user_id=user.id, client_ip=_client_ip(request), details={"reason": "linked_elsewhere"})
            return _finish(_to_app(settings, "/", error="google_linked_elsewhere"), settings)
        mine = db.query(UserIdentity).filter_by(provider=PROVIDER, user_id=user.id).first()
        if mine is not None and mine.subject != identity.subject:
            audit.record(db, "google_link_refused", user_id=user.id, client_ip=_client_ip(request), details={"reason": "already_linked"})
            return _finish(_to_app(settings, "/", error="google_already_linked"), settings)
        if existing is None:
            db.add(UserIdentity(user_id=user.id, provider=PROVIDER, subject=identity.subject, email=identity.email))
            db.commit()
        audit.record(db, "google_linked", user_id=user.id, client_ip=_client_ip(request))
        return _finish(_to_app(settings, "/", google="linked"), settings)

    if existing is None and not settings.google_auto_create:
        # Company instance: accounts are created by an administrator; Google only signs in to one already connected.
        audit.record(db, "google_failed", client_ip=_client_ip(request), details={"reason": "no_account"})
        return _finish(_to_app(settings, "/login", error="google_no_account"), settings)
    if existing is None:
        email = normalise_email(identity.email) if isinstance(identity.email, str) else ""
        if len(email) > 254 or email.count("@") != 1 or not all(email.split("@")):
            return _finish(_to_app(settings, "/login", error="google_unverified"), settings)
        user = _register_google_user(db, identity.subject, email)
        if user is None:
            audit.record(db, "google_failed", client_ip=_client_ip(request), details={"reason": "email_in_use"})
            return _finish(_to_app(settings, "/login", error="google_email_in_use"), settings)
    else:
        user = db.get(User, existing.user_id)
    if user is None or not user.is_active:
        audit.record(db, "google_failed", client_ip=_client_ip(request), details={"reason": "account_inactive"})
        return _finish(_to_app(settings, "/login", error="google_not_linked"), settings)
    if user.locked_until is not None and user.locked_until > utcnow():
        audit.record(db, "google_failed", user_id=user.id, client_ip=_client_ip(request), details={"reason": "locked"})
        return _finish(_to_app(settings, "/login", error="google_locked"), settings)
    user.last_login_at = utcnow()
    response = _to_app(settings, "/")
    start_session(db, settings, request, response, user, method="google")
    return _finish(response, settings)


def _register_google_user(db: Session, subject: str, email: str) -> User | None:
    user = User(email=email, role="analyst", password_hash="")
    try:
        db.add(user)
        db.flush()
        db.add(UserIdentity(user_id=user.id, provider=PROVIDER, subject=subject, email=email))
        db.commit()
    except IntegrityError:
        db.rollback()
        # A second callback for this Google account may have created it concurrently.
        identity = db.query(UserIdentity).filter_by(provider=PROVIDER, subject=subject).first()
        if identity is not None:
            return db.get(User, identity.user_id)
        if db.query(User).filter_by(email=email).first() is not None:
            return None
        raise
    return user


@router.get("/link")
def link_status(user: User = Depends(get_current_user), db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> dict:
    row = db.query(UserIdentity).filter_by(provider=PROVIDER, user_id=user.id).first()
    return {"enabled": _enabled(settings), "linked": row is not None, "email": row.email if row else None,
            "linked_at": row.linked_at.isoformat() if row else None,
            **({"can_disconnect": False} if not user.password_hash else {})}


@router.delete("/link", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_csrf)])
def unlink(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    row = db.query(UserIdentity).filter_by(provider=PROVIDER, user_id=user.id).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No Google account is connected.")
    if not user.password_hash:
        raise HTTPException(status.HTTP_409_CONFLICT, "Google is the only sign-in method for this account.")
    db.delete(row)
    db.commit()
    audit.record(db, "google_unlinked", user_id=user.id, client_ip=_client_ip(request))
    return Response(status_code=status.HTTP_204_NO_CONTENT)
