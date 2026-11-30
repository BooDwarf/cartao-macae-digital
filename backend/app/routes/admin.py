from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser, require_admin
from app.core.database import get_db
from app.schemas.audit_log import AuditLogResponse
from app.services.audit_log_service import AuditLogService

router = APIRouter(prefix="/admin", tags=["Admin"])


@router.get(
    "/audit-logs",
    response_model=list[AuditLogResponse],
    status_code=status.HTTP_200_OK,
    summary="List immutable audit logs ordered from newest to oldest (Admin)",
)
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    entity_type: str | None = Query(default=None, max_length=64),
    action: str | None = Query(default=None, max_length=100),
    db: Session = Depends(get_db),
    _current_user: AuthenticatedUser = Depends(require_admin),
) -> list[AuditLogResponse]:
    service = AuditLogService(db)
    logs = service.list_recent(
        limit=limit,
        offset=offset,
        entity_type=entity_type,
        action=action,
    )
    return [AuditLogResponse.model_validate(item) for item in logs]
