"""User accounts: creation and sign-in rules."""
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import hash_password, verify_password
from app.core.time import utcnow
from app.models import User, UserIdentity

ROLES = ("admin", "analyst")


class UserError(ValueError):
    pass


def normalise_email(email: str) -> str:
    return email.strip().lower()


def create_user(db: Session, settings: Settings, email: str, password: str, role: str) -> User:
    email = normalise_email(email)
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise UserError("Enter a valid email address.")
    if role not in ROLES:
        raise UserError(f"Role must be one of: {', '.join(ROLES)}.")
    if len(password) < settings.min_password_length:
        raise UserError(f"Password must be at least {settings.min_password_length} characters.")
    if db.scalar(select(User).where(User.email == email)):
        raise UserError("A user with that email already exists.")
    user = User(email=email, password_hash=hash_password(password), role=role)
    db.add(user)
    db.commit()
    return user


def set_initial_google_password(db: Session, settings: Settings, email: str, password: str) -> str:
    """Enable password login for an active Google account that has no password."""
    if len(password) < settings.min_password_length:
        raise UserError(f"Password must be at least {settings.min_password_length} characters.")

    google_users = select(UserIdentity.user_id).where(UserIdentity.provider == "google")
    change = (
        update(User)
        .where(
            User.email == normalise_email(email),
            User.is_active.is_(True),
            User.password_hash == "",
            User.id.in_(google_users),
        )
        .values(password_hash=hash_password(password))
        .returning(User.email)
    )
    updated_email = db.execute(change).scalar_one_or_none()
    if updated_email is None:
        db.rollback()
        raise UserError("No active Google-linked account without a TwinSight password matches that email.")
    db.commit()
    return updated_email


# SECURITY: password sign-in. Passwords exist only as Argon2id hashes (core/security.py). Unknown, inactive,
# locked and wrong-password cases do the same work and get the same answer, so accounts cannot be enumerated,
# and repeated failures lock the account for a while (brute-force protection).
def authenticate(db: Session, settings: Settings, email: str, password: str) -> User | None:
    """Return the user if sign-in succeeds, otherwise None.

    Every failure looks the same to the caller, so the response never reveals whether
    an email exists or an account is locked.
    """
    user = db.scalar(select(User).where(User.email == normalise_email(email)))
    now = utcnow()
    if user is None or not user.password_hash:
        verify_password(None, password)  # same work as a real check
        return None
    if not user.is_active:
        verify_password(user.password_hash, password)
        return None
    if user.locked_until and user.locked_until > now:
        verify_password(user.password_hash, password)
        return None
    if not verify_password(user.password_hash, password):
        user.failed_attempts = (user.failed_attempts or 0) + 1
        if user.failed_attempts >= settings.login_max_attempts:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_attempts = 0
        db.commit()
        return None
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    db.commit()
    return user
