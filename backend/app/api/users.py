"""Manage Users — administrators only. Permission is enforced here (role) and in the service (the rules)."""
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_csrf, require_role
from app.core.config import Settings, get_settings
from app.models import User
from app.schemas.users import UserAdminOut, UserCreate, UserUpdate
from app.services import user_admin
from app.services.users import UserError

router = APIRouter(prefix="/users", tags=["users"], dependencies=[Depends(require_role("admin"))])


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _target(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such user.")
    return user


@router.get("", response_model=list[UserAdminOut])
def list_users(db: Session = Depends(get_db)) -> list[dict]:
    return user_admin.list_users(db)


@router.post("", response_model=UserAdminOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
def create(body: UserCreate, request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
           actor: User = Depends(require_role("admin"))) -> dict:
    try:
        return user_admin.add_user(db, settings, actor, body.email, body.initial_password, body.role, _client_ip(request))
    except UserError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT if "already exists" in str(exc) else status.HTTP_422_UNPROCESSABLE_ENTITY,
                            str(exc)) from exc


@router.patch("/{user_id}", response_model=UserAdminOut, dependencies=[Depends(require_csrf)])
def update(user_id: int, body: UserUpdate, request: Request, db: Session = Depends(get_db),
           actor: User = Depends(require_role("admin"))) -> dict:
    target = _target(db, user_id)
    try:
        return user_admin.update_user(db, actor, target, role=body.role, active=body.is_active, client_ip=_client_ip(request))
    except user_admin.AdminError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
