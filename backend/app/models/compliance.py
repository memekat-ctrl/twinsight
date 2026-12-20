from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.time import utcnow


class ComplianceAssessment(Base):
    """One manual assessment of ONE twin version's uploaded configuration text against ONE profile.

    Append-only: a re-assessment is a new row. A version with no row is "Not assessed"; a newly applied
    version never inherits its parent's assessment. Results reference the version's immutable package
    by file name, hash and line numbers instead of copying configuration or benchmark text."""

    __tablename__ = "compliance_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), index=True)
    version_id: Mapped[int] = mapped_column(ForeignKey("twin_versions.id"), index=True)
    profile_id: Mapped[str] = mapped_column(String(80))
    profile_version: Mapped[int] = mapped_column(Integer)
    reference_id: Mapped[str] = mapped_column(String(80))
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    status: Mapped[str] = mapped_column(String(20))            # done / failed
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    app_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # The profile and reference entries exactly as applied (ids, criteria, titles, levels, pages): results stay
    # reproducible after the shipped catalogue changes. Small, one copy per assessment, never per result row.
    profile_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class ComplianceResult(Base):
    """One row per device (recommendation_id NULL: scope decision, software source, file hash) and one row
    per assessed device and recommendation (verdict, reason code, parameters, evidence line numbers)."""

    __tablename__ = "compliance_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("compliance_assessments.id"), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    recommendation_id: Mapped[str | None] = mapped_column(String(20), nullable=True)
    verdict: Mapped[str] = mapped_column(String(20))           # pass / fail / unknown / not_applicable | assessed / not_assessed
    reason_code: Mapped[str] = mapped_column(String(60))
    params: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    lines: Mapped[list | None] = mapped_column(JSON, nullable=True)   # 1-based lines in the device's configuration file
    scope: Mapped[str | None] = mapped_column(String(100), nullable=True)   # None / "global" / VDOM name
    config_file: Mapped[str | None] = mapped_column(String(500), nullable=True)   # device rows only
    config_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)  # device rows only
