from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_session, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.security import CSRF_COOKIE, SESSION_COOKIE, hash_token, new_token
from app.core.time import utcnow
from app.models import User, UserSession
from app.schemas.auth import LoginRequest, UserOut
from app.services import audit
from app.services.users import authenticate

router = APIRouter(prefix="/auth", tags=["auth"])

GENERIC_FAILURE = "Invalid email or password, or the account is temporarily locked."


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/login", response_model=UserOut)
def login(body: LoginRequest, request: Request, response: Response,
          db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> UserOut:
    user = authenticate(db, settings, body.email, body.password)
    if user is None:
        audit.record(db, "login_failed", client_ip=_client_ip(request))  # email deliberately not logged
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_FAILURE)

    start_session(db, settings, request, response, user, method="password")
    return UserOut(id=user.id, email=user.email, role=user.role)


def start_session(db: Session, settings: Settings, request: Request, response: Response, user: User,
                  method: str = "password") -> None:
    """Issue a TwinSight session for an authenticated user: one code path for password and Google sign-in, so both
    get the same session lifetime, cookies, flags and audit entry (the sign-in method is recorded)."""
    # SECURITY: session creation. The browser gets a long random token in an HttpOnly, SameSite=Strict cookie: page
    # scripts cannot read it and other sites cannot make the browser send it. The database stores only the
    # token's hash, so a copied database cannot be used to sign in.
    token = new_token()
    lifetime = timedelta(hours=settings.session_hours)
    db.add(UserSession(user_id=user.id, token_hash=hash_token(token), expires_at=utcnow() + lifetime))
    db.commit()
    audit.record(db, "login", user_id=user.id, client_ip=_client_ip(request), details={"method": method})

    max_age = int(lifetime.total_seconds())
    response.set_cookie(SESSION_COOKIE, token, max_age=max_age, httponly=True,
                        secure=settings.cookie_secure, samesite="strict", path="/")
    # Readable by the frontend on purpose: it echoes this value in the X-CSRF-Token header.
    response.set_cookie(CSRF_COOKIE, new_token(), max_age=max_age, httponly=False,
                        secure=settings.cookie_secure, samesite="strict", path="/")


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT,
             dependencies=[Depends(require_csrf)])
def logout(request: Request, response: Response, db: Session = Depends(get_db),
           session: UserSession = Depends(get_current_session)) -> Response:
    session = db.merge(session)
    session.revoked_at = utcnow()
    db.commit()
    audit.record(db, "logout", user_id=session.user_id, client_ip=_client_ip(request))
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut(id=user.id, email=user.email, role=user.role)
