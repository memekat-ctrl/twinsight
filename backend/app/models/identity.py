"""Sign in with Google: an external identity linked to an existing TwinSight account, and the short-lived state of
an authorization flow in progress. Both are new tables (create_all adds them; nothing existing changes)."""
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.core.time import utcnow


class UserIdentity(Base):
    """One external account (provider + stable subject id) → one TwinSight user. The TwinSight account, its role and
    its permissions are what signs in; the identity is only another key to the same door."""
    __tablename__ = "user_identities"
    __table_args__ = (UniqueConstraint("provider", "subject", name="uq_identity_provider_subject"),
                      UniqueConstraint("provider", "user_id", name="uq_identity_provider_user"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    provider: Mapped[str] = mapped_column(String(20))            # "google"
    subject: Mapped[str] = mapped_column(String(255))            # Google's stable `sub` claim, never the email
    email: Mapped[str | None] = mapped_column(String(254), nullable=True)   # as reported at link time, for display
    linked_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    user = relationship("User")


class OAuthState(Base):
    """A flow started by /auth/google/start: the state token (single use, 10 minutes), the PKCE verifier and nonce,
    and what to do on return (sign in, or link to the signed-in user)."""
    __tablename__ = "oauth_states"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    state_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    # hash of the transaction cookie set on the browser that started the flow; the callback must present it
    browser_hash: Mapped[str] = mapped_column(String(64))
    provider: Mapped[str] = mapped_column(String(20))
    mode: Mapped[str] = mapped_column(String(10))                 # "login" | "link"
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)   # link mode: who is linking
    code_verifier: Mapped[str] = mapped_column(String(128))
    nonce: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
