from collections.abc import Callable

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.database import get_db, get_session_factory
from app.models import AnalysisRun, Asset, Finding, FindingRequirement, Requirement, RequirementResult, User
from app.schemas.findings import FindingDetail, FindingOut, RequirementResultOut
from app.schemas.run import RunOut
from app.services import audit
from app.services.analysis import AnalysisError, create_run, execute_run, describe_requirement
from app.services.batfish_gateway import BatfishGateway, PybatfishGateway
from app.services.snapshots import get_snapshot_for_user

router = APIRouter(tags=["analysis"])

NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found.")


def get_gateway_factory() -> Callable[[Settings], BatfishGateway]:
    return lambda settings: PybatfishGateway(settings.batfish_host)


def _out(run: AnalysisRun) -> RunOut:
    return RunOut(id=run.id, snapshot_id=run.snapshot_id, kind=run.kind, status=run.status,
                  started_at=run.started_at, finished_at=run.finished_at, input_hash=run.input_hash,
                  batfish_network=run.batfish_network,
                  parse_gate=(run.parse_report or {}).get("gate"),
                  cabling=(run.parse_report or {}).get("cabling"),
                  preparation=(run.parse_report or {}).get("preparation"),
                  engine_versions=run.engine_versions, error=run.error,
                  static_checks=(run.config_facts or {}).get("static_checks") if isinstance((run.config_facts or {}).get("static_checks"), dict) else None)


@router.post("/snapshots/{snapshot_id}/analyse", response_model=RunOut,
             status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(require_csrf)])
def start_analysis(snapshot_id: int, request: Request, background: BackgroundTasks,
                   db: Session = Depends(get_db), user: User = Depends(get_current_user),
                   settings: Settings = Depends(get_settings),
                   session_factory: sessionmaker = Depends(get_session_factory),
                   gateway_factory=Depends(get_gateway_factory)) -> RunOut:
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    try:
        run = create_run(db, snapshot, user)
    except AnalysisError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit.record(db, "analyse", user_id=user.id, client_ip=request.client.host if request.client else None,
                 target_type="run", target_id=run.id, details={"snapshot_id": snapshot.id})
    background.add_task(execute_run, run.id, settings, session_factory, gateway_factory)
    return _out(run)


@router.get("/runs/{run_id}", response_model=RunOut)
def get_run(run_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> RunOut:
    run = db.get(AnalysisRun, run_id)
    if run is None or get_snapshot_for_user(db, run.snapshot_id, user) is None:
        raise NOT_FOUND
    return _out(run)


@router.get("/snapshots/{snapshot_id}/runs", response_model=list[RunOut])
def list_runs(snapshot_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    if get_snapshot_for_user(db, snapshot_id, user) is None:
        raise NOT_FOUND
    runs = db.scalars(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot_id)
                      .order_by(AnalysisRun.id.desc()))
    return [_out(r) for r in runs]


def _run_for_user(db: Session, run_id: int, user: User) -> AnalysisRun:
    run = db.get(AnalysisRun, run_id)
    if run is None or get_snapshot_for_user(db, run.snapshot_id, user) is None:
        raise NOT_FOUND
    return run


def _trace_paths(flow: dict) -> list[dict]:
    """The devices each stored trace of a tested flow passed through, in order, with its outcome: enough to draw the
    path, nothing more (no steps, packets or policies). A run stored without traces gives an empty list."""
    return [{"disposition": t.get("disposition"), "nodes": [h.get("node") for h in t.get("hops") or [] if h.get("node")]}
            for t in flow.get("traces") or [] if isinstance(t, dict)]


@router.get("/runs/{run_id}/requirements", response_model=list[RequirementResultOut])
def run_requirements(run_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    run = _run_for_user(db, run_id, user)
    rows = db.execute(select(RequirementResult, Requirement)
                      .join(Requirement, Requirement.id == RequirementResult.requirement_id)
                      .where(RequirementResult.run_id == run.id).order_by(Requirement.code)).all()
    out = []
    for result, req in rows:
        detail = result.detail or {}
        out.append(RequirementResultOut(code=req.code, kind=req.kind, description=describe_requirement(req), expected=req.expected,
                                        status=result.status, coverage=result.coverage,
                                        disposition=result.disposition, flows_tested=len(detail.get("flows") or []),
                                        failed_flows=int(detail.get("failed_flows") or 0),
                                        blocked_by_policy=detail.get("blocked_by_policy"),
                                        notes=list(detail.get("notes") or []),
                                        flows=[{**{k: f.get(k) for k in ("src", "dst", "src_label", "dst_label", "protocol",
                                                                         "port", "start", "dispositions", "query_error")},
                                                "traces": _trace_paths(f)}
                                               for f in detail.get("flows") or []],
                                        record=detail.get("record"), original_record=detail.get("original_record"),
                                        problems=list(detail.get("problems") or []),
                                        target_asset=(db.get(Asset, req.target_asset_id).asset_key if req.target_asset_id else None),
                                        limitation=detail.get("limitation"),
                                        target_interface=req.target_interface, record_index=detail.get("record_index"),
                                        matching_records=list(detail.get("matching_records") or []),
                                        record_match_known="matching_records" in detail,
                                        enforced_by=[str(x) for x in (req.enforced_by or [])]))
    return out


def _finding_out(db: Session, f: Finding, detail: bool = False):
    codes = list(db.scalars(select(Requirement.code).join(FindingRequirement,
                                                          FindingRequirement.requirement_id == Requirement.id)
                            .where(FindingRequirement.finding_id == f.id).order_by(Requirement.code)))
    device = db.get(Asset, f.asset_id).name if f.asset_id else None
    data = dict(id=f.id, run_id=f.run_id, type=f.type, title=f.title, summary=f.summary, device=device,
                grouping_key=f.grouping_key, review_status=f.review_status, requirement_codes=codes)
    return FindingDetail(**data, evidence=f.evidence) if detail else FindingOut(**data)


@router.get("/runs/{run_id}/findings", response_model=list[FindingOut])
def run_findings(run_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    run = _run_for_user(db, run_id, user)
    return [_finding_out(db, f) for f in db.scalars(select(Finding).where(Finding.run_id == run.id)
                                                    .order_by(Finding.id))]


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise NOT_FOUND
    _run_for_user(db, finding.run_id, user)  # raises 404 for other users
    from app.services.ai_propose import ALLOWED  # local import: avoids a cycle at startup
    out = _finding_out(db, finding, detail=True)
    supported = list(ALLOWED.get(finding.type, []))
    # The firewall change types are platform-bound: a denial at a Cisco ASA (the diagnosis recorded `acl_entry`) takes
    # access-list entry edits and no FortiOS policy edit; any other firewall finding is the other way round.
    platform = ((finding.evidence or {}).get("acl_entry") or {}).get("platform")
    platform = platform or ("asa" if (finding.evidence or {}).get("acl_entry") else "fortigate")
    bound = {"firewall_policy": "fortigate", "asa_acl": "asa", "ios_acl": "ios"}
    out.supported_changes = [t for t in supported if bound.get(t, platform) == platform]
    return out
