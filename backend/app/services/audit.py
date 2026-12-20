from sqlalchemy.orm import Session

from app.models import AuditLog


def record(db: Session, action: str, user_id: int | None = None, client_ip: str | None = None,
           target_type: str | None = None, target_id: int | None = None,
           details: dict | None = None) -> None:
    db.add(AuditLog(action=action, user_id=user_id, client_ip=client_ip,
                    target_type=target_type, target_id=target_id, details=details))
    db.commit()
