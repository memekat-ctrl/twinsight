from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.time import utcnow


class TwinVersion(Base):
    """One read-only version of a snapshot's working twin. Version 0 is the uploaded package; each "Apply to twin"
    adds a version holding a full copy of the repaired package. Nothing is ever deleted: rolling back only moves the
    snapshot's active pointer, and applying on top of an older version starts a new branch (parent_id)."""

    __tablename__ = "twin_versions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), index=True)
    number: Mapped[int] = mapped_column(Integer)
    parent_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    candidate_id: Mapped[int | None] = mapped_column(Integer, nullable=True)   # the applied candidate (None for v0)
    storage_path: Mapped[str] = mapped_column(String(500))                    # the package folder (v0: the upload)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
