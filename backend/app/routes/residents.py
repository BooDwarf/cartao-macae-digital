from __future__ import annotations

import uuid

from fastapi import APIRouter, Body, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.core.auth import (
    AuthenticatedUser,
    require_any_authenticated_role,
    require_operator_or_admin,
)
from app.core.database import get_db
from app.schemas.resident import (
    ResidentApproveRequest,
    ResidentCreate,
    ResidentResponse,
    ResidentSanctionRequest,
)
from app.schemas.validation import ValidationResponse
from app.services.resident_service import ResidentService
from app.services.validation_service import ValidationService

router = APIRouter(prefix="/residents", tags=["Residents"])


@router.post(
    "",
    response_model=ResidentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a Macaé resident (PENDING_APPROVAL)",
)
def register_resident(
    payload: ResidentCreate,
    request: Request,
    db: Session = Depends(get_db),
) -> ResidentResponse:
    service = ResidentService(db)
    return service.register_resident(
        payload,
        ip_address=request.client.host if request.client else None,
    )


@router.patch(
    "/{resident_id}/approve",
    response_model=ResidentResponse,
    status_code=status.HTTP_200_OK,
    summary="Approve a pending resident registration (Operator/Admin)",
)
def approve_resident(
    resident_id: uuid.UUID,
    request: Request,
    payload: ResidentApproveRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_operator_or_admin),
) -> ResidentResponse:
    service = ResidentService(db)
    return service.approve_resident(
        resident_id,
        actor=current_user,
        notes=payload.notes if payload is not None else None,
        ip_address=request.client.host if request.client else None,
    )


@router.patch(
    "/{resident_id}/sanction",
    response_model=ResidentResponse,
    status_code=status.HTTP_200_OK,
    summary="Apply a progressive sanction to a resident (Operator/Admin)",
)
def sanction_resident(
    resident_id: uuid.UUID,
    payload: ResidentSanctionRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_operator_or_admin),
) -> ResidentResponse:
    service = ResidentService(db)
    return service.sanction_resident(
        resident_id,
        payload,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
    )


@router.get(
    "/{resident_id}/validations",
    response_model=list[ValidationResponse],
    status_code=status.HTTP_200_OK,
    summary="List boarding validation history for a resident ordered newest to oldest (Owner/Operator/Admin)",
)
def list_resident_validations(
    resident_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_any_authenticated_role),
) -> list[ValidationResponse]:
    service = ValidationService(db)
    return service.list_resident_validations(
        resident_id,
        actor=current_user,
        limit=limit,
        offset=offset,
    )
