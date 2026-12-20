from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.time import utcnow


class Snapshot(Base):
    """One uploaded snapshot package (table 'snapshots' in the master spreadsheet)."""

    __tablename__ = "snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    uploaded_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    name: Mapped[str] = mapped_column(String(200))
    company_label: Mapped[str | None] = mapped_column(String(200), nullable=True)
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    format_version: Mapped[str] = mapped_column(String(20))
    captured_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    package_hash: Mapped[str] = mapped_column(String(64), index=True)
    storage_path: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(20))  # checking / ready / blocked / failed
    active_version_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # the working twin's current version
    package_check: Mapped[dict | None] = mapped_column(JSON, nullable=True)
