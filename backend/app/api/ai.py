import re

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models import AIExplanation, AnalysisRun, ChatMessage, Finding, User
from app.schemas.ai import ChatRequest
from app.services import audit
from app.services.ai_chat import chat, conversations
from app.services.ai_explain import explain_finding
from app.services.llm_client import GroqClient, LLMError
from app.services.snapshots import get_snapshot_for_user
from app.services.topology import pick_run

router = APIRouter(tags=["ai"])
NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found.")
UUID = re.compile(r"^[0-9a-f-]{36}$")


def get_llm_factory():
    return lambda settings: GroqClient(settings)


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _finding_for_user(db: Session, finding_id: int, user: User) -> Finding:
    finding = db.get(Finding, finding_id)
    run = db.get(AnalysisRun, finding.run_id) if finding else None
    if run is None or get_snapshot_for_user(db, run.snapshot_id, user) is None:
        raise NOT_FOUND
    return finding


@router.post("/findings/{finding_id}/explain", dependencies=[Depends(require_csrf)])
def explain(finding_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user),
            settings: Settings = Depends(get_settings), llm_factory=Depends(get_llm_factory)) -> dict:
    finding = _finding_for_user(db, finding_id, user)
    try:
        result = explain_finding(db, finding, user, llm_factory(settings), settings)
    except LLMError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    audit.record(db, "explain", user_id=user.id, client_ip=_ip(request), target_type="finding", target_id=finding.id,
                 details={"passed": result["passed"], "attempts": result["attempts"]})
    return result


@router.get("/findings/{finding_id}/explanations")
def explanations(finding_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    finding = _finding_for_user(db, finding_id, user)
    rows = db.scalars(select(AIExplanation).where(AIExplanation.finding_id == finding.id).order_by(AIExplanation.id.desc()))
    return [{"id": r.id, "attempt": r.attempt, "model": r.model, "created_at": r.created_at, "text": r.response,
             "passed": r.check_result.get("passed"), "problems": r.check_result.get("problems", [])} for r in rows]


@router.post("/snapshots/{snapshot_id}/chat", dependencies=[Depends(require_csrf)])
def ask(snapshot_id: int, body: ChatRequest, request: Request, db: Session = Depends(get_db),
        user: User = Depends(get_current_user), settings: Settings = Depends(get_settings),
        llm_factory=Depends(get_llm_factory)) -> dict:
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    existing = None
    if body.conversation_id is not None:
        if not UUID.match(body.conversation_id):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid conversation id.")
        existing = db.scalar(select(ChatMessage).where(ChatMessage.conversation_id == body.conversation_id))
        if existing is not None and (existing.user_id != user.id or existing.snapshot_id != snapshot.id):
            raise NOT_FOUND
    if existing is not None:
        # A conversation stays on the run it started with: follow-ups never mix results.
        run = db.get(AnalysisRun, existing.run_id)
        if body.run_id is not None and body.run_id != run.id:
            raise HTTPException(status.HTTP_409_CONFLICT, f"This conversation uses run #{run.id}. "
                                f"Start a new conversation to use run #{body.run_id}.")
    else:
        run = pick_run(db, snapshot, body.run_id)
        if body.run_id is not None and run is None:
            raise NOT_FOUND
    if run is None or run.status != "done":
        raise HTTPException(status.HTTP_409_CONFLICT, "Analyse this snapshot first: TwinSight AI answers from a completed run.")
    focus = None
    if body.finding_id is not None:
        focus = db.get(Finding, body.finding_id)
        if focus is None or focus.run_id != run.id:
            raise HTTPException(status.HTTP_409_CONFLICT, f"That finding is not part of run #{run.id}, which this conversation uses.")
    try:
        result = chat(db, snapshot, run, user, body.message, body.conversation_id, llm_factory(settings), settings, focus)
    except LLMError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    audit.record(db, "chat", user_id=user.id, client_ip=_ip(request), target_type="snapshot", target_id=snapshot.id,
                 details={"conversation_id": result["conversation_id"], "passed": not result["problems"]})
    return result


@router.get("/snapshots/{snapshot_id}/chats")
def list_conversations(snapshot_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    return conversations(db, snapshot, user)


@router.get("/snapshots/{snapshot_id}/chat/{conversation_id}")
def conversation(snapshot_id: int, conversation_id: str, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)) -> list[dict]:
    if get_snapshot_for_user(db, snapshot_id, user) is None:
        raise NOT_FOUND
    rows = db.scalars(select(ChatMessage).where(ChatMessage.conversation_id == conversation_id,
                                                ChatMessage.snapshot_id == snapshot_id,
                                                ChatMessage.user_id == user.id).order_by(ChatMessage.id)).all()
    return [{"sender": m.sender, "content": m.content, "sent_at": m.sent_at, "model": m.model, "run_id": m.run_id,
             "problems": (m.check_result or {}).get("problems", []), "references": (m.check_result or {}).get("references"),
             "usage": (m.check_result or {}).get("usage"), "finding_id": (m.check_result or {}).get("finding_id"),
             "omitted": (m.check_result or {}).get("omitted", []), "cut_off": (m.check_result or {}).get("cut_off", False)} for m in rows]
