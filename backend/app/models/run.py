from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.time import utcnow


class AnalysisRun(Base):
    """One analysis of a snapshot (table 'analysis_runs' in the master spreadsheet).

    candidate_id gets its foreign key once the candidates table exists (Simulation Lab).
    """

    __tablename__ = "analysis_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), index=True)
    candidate_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kind: Mapped[str] = mapped_column(String(20), default="original")  # original / candidate
    # The working-twin version this run analysed (or, for a candidate run, the version its candidate was built on).
    # None on runs made before versions existed: those belong to version 0.
    version_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(20))  # queued / running / done / failed / blocked
    started_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    input_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    batfish_network: Mapped[str] = mapped_column(String(120))
    batfish_snapshot: Mapped[str] = mapped_column(String(120))
    parse_report: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    engine_versions: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # W2: per-interface state from this run's own analysis (admin state, switchport mode, allowed VLANs), kept so
    # issue tracking can confirm a resolution from THIS run. None on runs made before W2: those cannot confirm one.
    config_facts: Mapped[dict | None] = mapped_column(JSON, nullable=True)
