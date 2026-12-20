"""Shared checks used by endpoints: who is signed in, and CSRF protection."""
from fastapi import Cookie, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, hash_token, tokens_match
from app.core.time import utcnow
from app.models import User, UserSession

NOT_SIGNED_IN = HTTPException(status.HTTP_401_UNAUTHORIZED, "Not signed in.")


def get_current_session(
    db: Session = Depends(get_db),
    token: str | None = Cookie(default=None, alias=SESSION_COOKIE),
) -> UserSession:
    if not token:
        raise NOT_SIGNED_IN
    # SECURITY: session validation, run on every protected request. The token must match a stored hash, be neither
    # revoked nor expired, and belong to an account that is still active, so signing out or deactivating a user
    # takes effect on the very next request.
    session = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if (session is None or session.revoked_at is not None or session.expires_at <= utcnow()
            or not session.user.is_active):
        raise NOT_SIGNED_IN
    return session


def get_current_user(session: UserSession = Depends(get_current_session)) -> User:
    return session.user


# SECURITY: CSRF protection (double-submit token) on every state-changing route, a second layer behind SameSite.
# Even if another website got the browser to send the cookies, it cannot read the CSRF cookie to copy its value
# into the required header.
def require_csrf(
    cookie_value: str | None = Cookie(default=None, alias=CSRF_COOKIE),
    header_value: str | None = Header(default=None, alias=CSRF_HEADER),
) -> None:
    if not tokens_match(cookie_value, header_value):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing or invalid CSRF token.")


# SECURITY: the role check, enforced on the server for admin-only routes (user management, health details).
# Hiding a menu item in the frontend is only a convenience; this is the actual control.
def require_role(*roles: str):
    def checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Not allowed for your role.")
        return user
    return checker
