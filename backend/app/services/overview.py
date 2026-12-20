"""One summary for the Home page and the Alerts header.

Two different runs can matter at once, and both are named:
- latest_run:  the most recent run of any status (so the page can show "running" or "failed");
- results_run: the most recent COMPLETED run, which all counts and findings come from.
"""
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AnalysisRun, Asset, Finding, FindingRequirement, Requirement, RequirementResult, Snapshot

LATEST_FINDINGS = 5


def _run_info(run: AnalysisRun | None) -> dict[str, Any] | None:
    if run is None:
        return None
    gate = (run.parse_report or {}).get("gate") or {}
    return {"id": run.id, "status": run.status, "started_at": run.started_at, "finished_at": run.finished_at,
            "error": run.error,
            "parse_gate": ({k: gate.get(k) for k in ("gate", "files_read", "cables_read", "known_warnings")}
                           | {"problems": len(gate.get("problems") or [])}) if gate else None}


def _issue_counts(db, settings, snapshot, version):
    from app.services.issues import issues_for_version
    try:
        report = issues_for_version(db, settings, snapshot, version)
    except Exception:
        return None
    return report.get("counts") if report.get("state") == "ready" else None


def build_overview(db: Session, snapshot: Snapshot, settings=None) -> dict[str, Any]:
    # ORIGINAL analyses only: a Simulation Lab candidate run tests a COPY, so it never describes the snapshot itself.
    from app.services.twin import analysis_state, ensure_versions, in_version, pass_counts  # local import: avoids a cycle
    version = ensure_versions(db, snapshot)
    # The ACTIVE twin version's original analyses only: while its fresh analysis runs (or if it failed) there are no
    # results, so an older version's results are never presented as current.
    runs = (select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id, AnalysisRun.kind == "original", in_version(version))
            .order_by(AnalysisRun.id.desc()))
    latest = db.scalar(runs)
    # Current results exist only when the version's LATEST attempt completed. While a re-analysis is queued/running,
    # or after it failed/blocked, an older successful run is NOT shown as current (review fix 1).
    results_run = latest if latest is not None and latest.status == "done" else None

    check = snapshot.package_check or {}
    severities = Counter(i.get("severity") for i in check.get("issues") or [])
    overview: dict[str, Any] = {
        "snapshot": {"id": snapshot.id, "name": snapshot.name, "company_label": snapshot.company_label,
                     "synthetic": snapshot.synthetic, "captured_at": snapshot.captured_at,
                     "uploaded_at": snapshot.uploaded_at, "status": snapshot.status,
                     "package_hash": snapshot.package_hash},
        "package_check": {"result": check.get("result"), "summary": check.get("summary") or {},
                          "errors": severities.get("error", 0), "warnings": severities.get("warning", 0)},
        "runs_total": len(db.scalars(select(AnalysisRun.id).where(AnalysisRun.snapshot_id == snapshot.id,
                                                                  AnalysisRun.kind == "original", in_version(version))).all()),
        "active_version": {"id": version.id, "number": version.number, "parent_id": version.parent_id,
                           "candidate_id": version.candidate_id, "created_at": version.created_at,
                           "state": analysis_state(latest), "counts": pass_counts(db, results_run.id) if results_run else None,
                           # Tracked ISSUE counts across this version's ancestry (W2) — not the per-run finding counts.
                           "issues": _issue_counts(db, settings, snapshot, version) if results_run else None},
        "latest_run": _run_info(latest),
        "results_run": _run_info(results_run),
        "requirements": None,
        "findings": None,
        "note": None,
        "issues": None,
    }
    if settings is not None:  # W2: issue statuses of the ACTIVE version (none while it updates or if it failed)
        from app.services.issues import issues_for_version
        tracked = issues_for_version(db, settings, snapshot, version)
        overview["issues"] = {"state": tracked["state"], "note": tracked["note"], "counts": tracked["counts"],
                              "run_id": (tracked["run"] or {}).get("id")}
    if results_run is None:
        overview["note"] = "No completed analysis yet: no requirement results or findings."
        return overview

    by_kind: dict[str, Counter] = {}
    coverage: Counter = Counter()
    rows = db.execute(select(RequirementResult.status, RequirementResult.coverage, Requirement.kind)
                      .join(Requirement, Requirement.id == RequirementResult.requirement_id)
                      .where(RequirementResult.run_id == results_run.id)).all()
    projected_pass = 0
    for status, cov, kind in rows:
        by_kind.setdefault(kind, Counter())[status] += 1
        coverage[cov] += 1
        projected_pass += status == "pass" and cov == "projected"
    total: Counter = sum(by_kind.values(), Counter())
    overview["requirements"] = {
        "total": {s: total.get(s, 0) for s in ("pass", "fail", "unknown")},
        "by_kind": {k: {s: c.get(s, 0) for s in ("pass", "fail", "unknown")} for k, c in sorted(by_kind.items())},
        "coverage": dict(sorted(coverage.items())),
        # Passes that rest on a projected (assumed) service restart, not on a recorded observation. They are
        # included in total.pass; this count lets pages show them separately.
        "projected_pass": projected_pass,
    }

    findings = list(db.scalars(select(Finding).where(Finding.run_id == results_run.id).order_by(Finding.id)))
    names = {a.id: a.name for a in db.scalars(select(Asset).where(Asset.snapshot_id == snapshot.id))}
    latest_items = []
    for f in findings[:LATEST_FINDINGS]:
        codes = list(db.scalars(select(Requirement.code)
                                .join(FindingRequirement, FindingRequirement.requirement_id == Requirement.id)
                                .where(FindingRequirement.finding_id == f.id).order_by(Requirement.code)))
        latest_items.append({"id": f.id, "type": f.type, "title": f.title, "summary": f.summary,
                             "device": names.get(f.asset_id), "requirement_codes": codes,
                             "review_status": f.review_status})
    overview["findings"] = {
        "total": len(findings),
        "open": sum(1 for f in findings if f.review_status == "open"),
        "by_type": dict(sorted(Counter(f.type for f in findings).items())),
        "latest": latest_items,
    }
    return overview
