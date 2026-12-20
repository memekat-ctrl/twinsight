from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.api.ai import _finding_for_user, get_llm_factory
from app.api.deps import get_current_user, require_csrf
from app.api.runs import _out as run_out
from app.api.runs import get_gateway_factory
from app.core.config import Settings, get_settings
from app.core.database import get_db, get_session_factory
from app.core.time import utcnow
from app.models import AnalysisRun, Candidate, User
from app.schemas.run import RunOut
from app.schemas.simulation import CandidateRequest
from app.services import audit
from app.services.ai_propose import propose_with_ai
from app.services.analysis import AnalysisError, execute_run
from app.services.llm_client import LLMError
from app.services.simulation import (NOTE, SimulationError, compare, create_candidate, create_candidate_run,
                                     export_diff, export_report, latest_candidate_run)
from app.services.snapshots import get_snapshot_for_user

router = APIRouter(tags=["simulation"])
NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found.")


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _candidate_for_user(db: Session, candidate_id: int, user: User) -> Candidate:
    candidate = db.get(Candidate, candidate_id)
    if candidate is None or get_snapshot_for_user(db, candidate.snapshot_id, user) is None:
        raise NOT_FOUND
    return candidate


def _view(db: Session, c: Candidate) -> dict:
    from app.services.twin import version_of_run  # local import: avoids a cycle at startup
    run = latest_candidate_run(db, c)
    base = db.get(AnalysisRun, c.base_run_id)
    base_version = version_of_run(db, base) if base else None
    return {"id": c.id, "finding_id": c.finding_id, "base_run_id": c.base_run_id, "proposed_by": c.proposed_by,
            "snapshot_id": c.snapshot_id,                                    # the snapshot this candidate belongs to
            "base_version": {"id": base_version.id, "number": base_version.number} if base_version else None,
            "change": c.change, "validation": c.validation, "validation_notes": c.validation_notes or [],
            "changed_files": [{"file": f["file"], "diff": f["diff"]} for f in c.changed_files],
            "result_state": c.result_state, "created_at": c.created_at, "exported_at": c.exported_at,
            "candidate_run": run_out(run).model_dump() if run else None, "comparison": compare(db, c),
            "ai": ({"model": c.proposal_log.get("model"), "rationale": c.proposal_log.get("rationale"),
                    "attempts": len(c.proposal_log.get("attempts", [])),
                    **{k: c.proposal_log[k] for k in ("vocabulary_devices", "request_tokens_estimate", "request_token_limit", "not_asked")
                       if k in c.proposal_log},
                    # present only when the model's sentence was withheld: the text and why
                    **({"rationale_rejected": c.proposal_log["rationale_rejected"]} if c.proposal_log.get("rationale_rejected") else {})}
                   if c.proposal_log else None),
            "note": NOTE}


@router.post("/findings/{finding_id}/candidates", status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(require_csrf)])
def propose(finding_id: int, body: CandidateRequest, request: Request, db: Session = Depends(get_db),
            user: User = Depends(get_current_user), settings: Settings = Depends(get_settings)) -> dict:
    finding = _finding_for_user(db, finding_id, user)
    try:
        candidate = create_candidate(db, settings, finding, user, body.change.model_dump(), proposed_by="analyst")
    except SimulationError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit.record(db, "create_candidate", user_id=user.id, client_ip=_ip(request), target_type="candidate",
                 target_id=candidate.id, details={"validation": candidate.validation, "type": body.change.type})
    return _view(db, candidate)


@router.get("/findings/{finding_id}/devices/{device}/acls")
def device_acls(finding_id: int, device: str, db: Session = Depends(get_db), user: User = Depends(get_current_user),
                settings: Settings = Depends(get_settings)) -> dict:
    """The named access-lists of one device in the configuration a candidate for this finding would edit (the package
    of the finding's run), with their bindings and ordered entries, plus the finding's deciding entry when it was
    verified for this device. Non-ASA devices answer platform only, so the form shows the right controls."""
    from app.services import asa_acl
    from app.services.analysis import Package
    from app.services.simulation import _config_for
    from app.services.twin import run_storage_path
    finding = _finding_for_user(db, finding_id, user)
    run = db.get(AnalysisRun, finding.run_id)
    snapshot = get_snapshot_for_user(db, run.snapshot_id, user)
    package = Package(settings, snapshot, run_storage_path(db, run))
    try:
        rel, text = _config_for(package, device)
    except SimulationError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    from app.services import ios_acl
    endpoint = any(a.get("ip") and a["id"].lower() == device.lower() for a in package.json("assets_file", "assets.json")["assets"])
    if asa_acl.is_asa(text):
        view = asa_acl.summary(asa_acl.parse(text))
    elif ios_acl.is_ios(text) and not endpoint:                       # hosts are modelled as IOS too; they have no access-lists to edit
        view = ios_acl.summary(ios_acl.parse(text))
    else:
        return {"device": device, "config_file": rel, "platform": "fortigate" if "config system" in text else "other",
                "acls": [], "deciding": None}
    ev = finding.evidence or {}
    node = str((ev.get("decision_point") or {}).get("node") or "").lower()
    deciding = ev.get("acl_entry") if node == device.lower() else None
    order = ev.get("acl_order") if node == device.lower() else None
    return {"device": device, "config_file": rel, **view, "deciding": deciding, "order": order}


@router.post("/findings/{finding_id}/candidates/ai", status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(require_csrf)])
def propose_ai(finding_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user),
               settings: Settings = Depends(get_settings), llm_factory=Depends(get_llm_factory)) -> dict:
    """The AI proposes; validation decides; a human starts the simulation (never automatic)."""
    finding = _finding_for_user(db, finding_id, user)
    try:
        candidate = propose_with_ai(db, settings, finding, user, llm_factory(settings))
    except LLMError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except SimulationError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit.record(db, "create_candidate", user_id=user.id, client_ip=_ip(request), target_type="candidate",
                 target_id=candidate.id, details={"validation": candidate.validation, "proposed_by": "ai"})
    return _view(db, candidate)


@router.get("/candidates/{candidate_id}/proposal-log")
def proposal_log(candidate_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    candidate = _candidate_for_user(db, candidate_id, user)
    if not candidate.proposal_log:
        raise NOT_FOUND
    return candidate.proposal_log


@router.get("/findings/{finding_id}/candidates")
def list_candidates(finding_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    finding = _finding_for_user(db, finding_id, user)
    rows = db.scalars(select(Candidate).where(Candidate.finding_id == finding.id).order_by(Candidate.id.desc()))
    return [{"id": c.id, "proposed_by": c.proposed_by, "type": c.change.get("type"), "validation": c.validation,
             "result_state": c.result_state, "created_at": c.created_at} for c in rows]


@router.get("/candidates/{candidate_id}")
def get_candidate(candidate_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    return _view(db, _candidate_for_user(db, candidate_id, user))


@router.post("/candidates/{candidate_id}/simulate", response_model=RunOut, status_code=status.HTTP_202_ACCEPTED,
             dependencies=[Depends(require_csrf)])
def simulate(candidate_id: int, request: Request, background: BackgroundTasks, db: Session = Depends(get_db),
             user: User = Depends(get_current_user), settings: Settings = Depends(get_settings),
             session_factory: sessionmaker = Depends(get_session_factory),
             gateway_factory=Depends(get_gateway_factory)) -> RunOut:
    candidate = _candidate_for_user(db, candidate_id, user)
    try:
        run = create_candidate_run(db, candidate, user)
    except AnalysisError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit.record(db, "simulate", user_id=user.id, client_ip=_ip(request), target_type="candidate",
                 target_id=candidate.id, details={"run_id": run.id})
    background.add_task(execute_run, run.id, settings, session_factory, gateway_factory)
    return run_out(run)


@router.get("/candidates/{candidate_id}/export", response_class=PlainTextResponse)
def export(candidate_id: int, request: Request, format: str = "report", db: Session = Depends(get_db),
           user: User = Depends(get_current_user)) -> PlainTextResponse:
    candidate = _candidate_for_user(db, candidate_id, user)
    if format not in ("report", "diff"):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "format must be 'report' or 'diff'.")
    body = export_report(db, candidate) if format == "report" else export_diff(candidate)
    candidate.exported_at = utcnow()
    db.commit()
    audit.record(db, "export", user_id=user.id, client_ip=_ip(request), target_type="candidate",
                 target_id=candidate.id, details={"format": format})
    suffix = "md" if format == "report" else "diff"
    return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="twinsight-candidate-{candidate.id}.{suffix}"'})
