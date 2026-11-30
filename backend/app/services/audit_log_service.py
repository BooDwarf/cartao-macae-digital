from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.enums import AuditActorType
from app.repositories.audit_log_repository import AuditLogRepository


class AuditLogService:
    """Domain service for writing and querying the immutable municipal audit trail."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._repo = AuditLogRepository(db)

    def record(
        self,
        *,
        actor_type: AuditActorType,
        actor_id: str | None,
        action: str,
        entity_type: str,
        entity_id: uuid.UUID | None = None,
        details: dict[str, Any] | None = None,
        ip_address: str | None = None,
    ) -> AuditLog:
        """Stage an audit log entry inside the current unit-of-work transaction."""
        entry = AuditLog(
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            details=details,
            ip_address=ip_address,
        )
        return self._repo.create(entry)

    def list_recent(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        entity_type: str | None = None,
        action: str | None = None,
    ) -> list[AuditLog]:
        return self._repo.list_recent(
            limit=limit,
            offset=offset,
            entity_type=entity_type,
            action=action,
        )
