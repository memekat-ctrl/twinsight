from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.time import utcnow


class Candidate(Base):
    """A proposed fix, tested on a COPY of the snapshot (table 'candidates').
    A successful candidate never marks the original finding resolved."""

    __tablename__ = "candidates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), index=True)
    base_run_id: Mapped[int] = mapped_column(ForeignKey("analysis_runs.id"))
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    proposed_by: Mapped[str] = mapped_column(String(20))  # ai / analyst
    change: Mapped[dict] = mapped_column(JSON)
    changed_files: Mapped[list] = mapped_column(JSON, default=list)
    storage_path: Mapped[str] = mapped_column(String(500), default="")
    validation: Mapped[str] = mapped_column(String(20))  # valid / rejected
    validation_notes: Mapped[list | None] = mapped_column(JSON, nullable=True)
    result_state: Mapped[str] = mapped_column(String(20), default="not_run")  # not_run / verified / projected
    exported_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # AI proposals only: every attempt's prompt, raw reply, problems and the AI's rationale.
    proposal_log: Mapped[dict | None] = mapped_column(JSON, nullable=True)
