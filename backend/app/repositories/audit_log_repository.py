from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog


class AuditLogRepository:
    """SQLAlchemy persistence layer for immutable administrative/security audit logs."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def create(self, audit_log: AuditLog) -> AuditLog:
        self._db.add(audit_log)
        self._db.flush()
        return audit_log

    def list_recent(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        entity_type: str | None = None,
        action: str | None = None,
    ) -> list[AuditLog]:
        stmt = select(AuditLog)
        if entity_type is not None:
            stmt = stmt.where(AuditLog.entity_type == entity_type)
        if action is not None:
            stmt = stmt.where(AuditLog.action == action)
        stmt = (
            stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset(offset)
            .limit(limit)
        )
        return list(self._db.execute(stmt).scalars().all())
