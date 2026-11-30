from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.core.auth import (
    AuthenticatedUser,
    require_admin,
    require_operator_or_admin,
)
from app.core.database import get_db
from app.models.enums import ReactivationStatus
from app.schemas.audit_log import AuditLogResponse
from app.schemas.reactivation import (
    ReactivationRequestResponse,
    ReactivationReviewRequest,
)
from app.services.audit_log_service import AuditLogService
from app.services.reactivation_service import ReactivationService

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


@router.get(
    "/reactivations",
    response_model=list[ReactivationRequestResponse],
    status_code=status.HTTP_200_OK,
    summary="List 60-day inactivity reactivation requests for Casa do Cartão review (Operator/Admin)",
)
def list_reactivation_requests(
    request_status: ReactivationStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _current_user: AuthenticatedUser = Depends(require_operator_or_admin),
) -> list[ReactivationRequestResponse]:
    service = ReactivationService(db)
    return service.list_requests(
        status=request_status,
        limit=limit,
        offset=offset,
    )


@router.patch(
    "/reactivations/{request_id}/review",
    response_model=ReactivationRequestResponse,
    status_code=status.HTTP_200_OK,
    summary="Approve or reject a pending reactivation request (Operator/Admin)",
)
def review_reactivation_request(
    request_id: uuid.UUID,
    payload: ReactivationReviewRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_operator_or_admin),
) -> ReactivationRequestResponse:
    service = ReactivationService(db)
    return service.review_request(
        request_id,
        payload,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
    )
