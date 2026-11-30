from __future__ import annotations

import uuid

from fastapi import APIRouter, Body, Depends, Request, status
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser, require_operator_or_admin
from app.core.database import get_db
from app.schemas.resident import (
    ResidentApproveRequest,
    ResidentCreate,
    ResidentResponse,
    ResidentSanctionRequest,
)
from app.services.resident_service import ResidentService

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
