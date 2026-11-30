from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser, require_admin
from app.core.database import get_db
from app.models.enums import ValidatorStatus
from app.schemas.validator import (
    ValidatorCreate,
    ValidatorCreateResponse,
    ValidatorResponse,
)
from app.services.validator_service import ValidatorService

router = APIRouter(prefix="/validators", tags=["Validators"])


@router.post(
    "",
    response_model=ValidatorCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Provision a Prodata fare validator terminal (Admin)",
)
def create_validator(
    payload: ValidatorCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_admin),
) -> ValidatorCreateResponse:
    service = ValidatorService(db)
    return service.create_validator(
        payload,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
    )


@router.get(
    "",
    response_model=list[ValidatorResponse],
    status_code=status.HTTP_200_OK,
    summary="List registered Prodata fare validators",
)
def list_validators(
    validator_status: ValidatorStatus | None = Query(default=None, alias="status"),
    bus_line_id: uuid.UUID | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[ValidatorResponse]:
    service = ValidatorService(db)
    validators = service.list_validators(
        status=validator_status,
        bus_line_id=bus_line_id,
    )
    return [ValidatorResponse.model_validate(item) for item in validators]
