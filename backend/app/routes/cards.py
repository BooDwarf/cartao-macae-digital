from __future__ import annotations

import uuid

from fastapi import APIRouter, Body, Depends, Request, status
from sqlalchemy.orm import Session

from app.core.auth import (
    AuthenticatedUser,
    require_any_authenticated_role,
    require_operator_or_admin,
    require_resident_or_admin,
)
from app.core.database import get_db
from app.schemas.card import (
    CardLeaseResponse,
    CardResponse,
    CardRevokeRequest,
    DigitalCardProvisionRequest,
    PhysicalCardCreate,
)
from app.schemas.reactivation import (
    ReactivationRequestCreate,
    ReactivationRequestResponse,
)
from app.services.card_service import CardService
from app.services.reactivation_service import ReactivationService

router = APIRouter(prefix="/cards", tags=["Cards"])


@router.post(
    "/physical",
    response_model=CardResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue a physical Macaé Cidadão card for an ACTIVE resident (Operator/Admin)",
)
def issue_physical_card(
    payload: PhysicalCardCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_operator_or_admin),
) -> CardResponse:
    service = CardService(db)
    return service.issue_physical_card(
        payload,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/provision",
    response_model=CardLeaseResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Provision a digital ECDSA P-256 card with atomic Device Binding and 30-day Lease (Resident/Admin)",
)
def provision_digital_card(
    payload: DigitalCardProvisionRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_resident_or_admin),
) -> CardLeaseResponse:
    service = CardService(db)
    return service.provision_digital_card(
        payload,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/{card_id}/renew-lease",
    response_model=CardLeaseResponse,
    status_code=status.HTTP_200_OK,
    summary="Renew offline ES256 Lease certificate for +30 days (Resident/Admin)",
)
def renew_card_lease(
    card_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_resident_or_admin),
) -> CardLeaseResponse:
    service = CardService(db)
    return service.renew_lease(
        card_id,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
    )


@router.patch(
    "/{card_id}/revoke",
    response_model=CardResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke a single card independently without affecting coexisting cards (Owner/Operator/Admin)",
)
def revoke_card(
    card_id: uuid.UUID,
    request: Request,
    payload: CardRevokeRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_any_authenticated_role),
) -> CardResponse:
    service = CardService(db)
    return service.revoke_card(
        card_id,
        actor=current_user,
        reason=payload.reason if payload is not None else None,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/{card_id}/reactivation-requests",
    response_model=ReactivationRequestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit assisted reactivation request for a card locked after 60 days of inactivity (Resident/Admin)",
)
def create_reactivation_request(
    card_id: uuid.UUID,
    payload: ReactivationRequestCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_resident_or_admin),
) -> ReactivationRequestResponse:
    service = ReactivationService(db)
    return service.create_request(
        card_id,
        payload,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
    )
