"""Administrator actions on accounts: list, create, change role, deactivate / reactivate.

The rules live here, not in the HTTP layer, so the CLI and the API cannot disagree:
- an administrator may not demote or deactivate their own account (ever — simplest to reason about, and it also
  covers the single-admin instance);
- the last active administrator may not be demoted or deactivated by anyone;
- deactivating an account revokes every live session of that account in the same transaction, so the next request
  from that browser is a 401 and password / Google sign-in are refused (`authenticate` and the Google callback already
  check `is_active`); reactivating does not bring old sessions back;
- a role change and a status change requested together are one transaction: either both are saved or neither
  (see `update_user`, which also makes the last-admin rule safe when two administrators act at the same instant).
First-administrator creation stays in the CLI (`python -m app.cli create-user`).
"""
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.time import utcnow
from app.models import AuditLog, User, UserIdentity, UserSession
from app.services import audit
from app.services.users import ROLES, UserError, create_user


class AdminError(UserError):
    """A rule stopped the change; the message is safe to show."""


def list_users(db: Session) -> list[dict]:
    linked = {uid for (uid,) in db.execute(select(UserIdentity.user_id).where(UserIdentity.provider == "google"))}
    rows = db.scalars(select(User).order_by(User.created_at, User.id)).all()
    return [_row(u, u.id in linked) for u in rows]


def _row(u: User, google_linked: bool) -> dict:
    return {"id": u.id, "email": u.email, "role": u.role, "is_active": bool(u.is_active),
            "has_password": bool(u.password_hash), "google_linked": google_linked,
            "created_at": u.created_at, "last_login_at": u.last_login_at}


def get_user(db: Session, user: User) -> dict:
    return _row(user, _linked(db, user.id))


def active_admin_count(db: Session) -> int:
    return int(db.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True))) or 0)


def add_user(db: Session, settings: Settings, actor: User, email: str, password: str, role: str,
             client_ip: str | None = None) -> dict:
    user = create_user(db, settings, email, password, role)          # same validation as the CLI (email, role, length, duplicate)
    audit.record(db, "user_created", user_id=actor.id, client_ip=client_ip, target_type="user", target_id=user.id,
                 details={"role": role})
    return _row(user, False)


def _before_write(db: Session) -> None:
    """Hook between the decision and the write; tests use it to line two administrators up on the same instant."""


# SECURITY: account changes by an administrator. The last active administrator cannot be removed or demoted,
# and deactivating an account revokes its sessions in the same transaction, so access ends at once and not
# when the session would have expired.
def update_user(db: Session, actor: User, target: User, *, role: str | None = None, active: bool | None = None,
                client_ip: str | None = None) -> dict:
    """Apply a role change and/or an active change as ONE transaction.

    Nothing is written until every rule has passed, and the rules that depend on other rows (the last active
    administrator) are evaluated by the database inside the UPDATE itself — `WHERE … AND (count of active admins) > 1`
    — together with an optimistic check that the row is still as this administrator saw it. SQLite runs one writer
    at a time, so two administrators removing each other at the same instant cannot both succeed: the second UPDATE
    re-counts after the first committed, matches no row, and the request is refused. Session revocation and the audit
    rows are part of the same transaction, so a failure anywhere leaves role and status exactly as they were.
    """
    if role is not None and role not in ROLES:
        raise AdminError(f"Role must be one of: {', '.join(ROLES)}.")
    new_role = role if role is not None else target.role
    new_active = active if active is not None else bool(target.is_active)
    old_role, old_active = target.role, bool(target.is_active)
    if target.id == actor.id and new_role != "admin":
        raise AdminError("You cannot change your own role. Ask another administrator.")
    if target.id == actor.id and not new_active:
        raise AdminError("You cannot deactivate your own account. Ask another administrator.")
    if new_role == old_role and new_active == old_active:
        return _row(target, _linked(db, target.id))                                     # nothing to do, nothing written

    removes_an_admin = old_role == "admin" and old_active and (new_role != "admin" or not new_active)
    active_admins = select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True)).scalar_subquery()
    change = (update(User).where(User.id == target.id, User.role == old_role, User.is_active.is_(old_active))
              .values(role=new_role, is_active=new_active))
    if removes_an_admin:
        change = change.where(active_admins > 1)
    try:
        _before_write(db)
        written = db.execute(change).rowcount
        if written != 1:
            db.rollback()
            db.refresh(target)
            if target.role != old_role or bool(target.is_active) != old_active:
                raise AdminError("This account was just changed by another administrator. Reload and try again.")
            raise AdminError("This is the last active administrator. Make someone else an administrator first.")
        revoked = 0
        if old_active and not new_active:
            revoked = db.execute(update(UserSession).where(UserSession.user_id == target.id, UserSession.revoked_at.is_(None))
                                 .values(revoked_at=utcnow())).rowcount
        if new_role != old_role:
            db.add(AuditLog(action="user_role_changed", user_id=actor.id, client_ip=client_ip, target_type="user",
                            target_id=target.id, details={"from": old_role, "to": new_role}))
        if new_active != old_active:
            db.add(AuditLog(action="user_deactivated" if not new_active else "user_reactivated", user_id=actor.id,
                            client_ip=client_ip, target_type="user", target_id=target.id,
                            details={"sessions_revoked": revoked} if not new_active else None))
        db.commit()
    except AdminError:
        raise
    except Exception:
        db.rollback()
        raise
    db.refresh(target)
    return _row(target, _linked(db, target.id))


def _linked(db: Session, user_id: int) -> bool:
    return db.scalar(select(UserIdentity.id).where(UserIdentity.provider == "google", UserIdentity.user_id == user_id)) is not None
