from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.auth import get_current_validator
from app.core.database import get_db
from app.models.validator import Validator
from app.schemas.validation import (
    OfflineSyncRequest,
    OfflineSyncResponse,
    ValidationResponse,
    ValidationTapRequest,
    ValidationTapResponse,
)
from app.services.validation_service import ValidationService

router = APIRouter(prefix="/validations", tags=["Validations"])


@router.post(
    "/tap",
    response_model=ValidationTapResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_403_FORBIDDEN: {"model": ValidationTapResponse},
        status.HTTP_409_CONFLICT: {"model": ValidationTapResponse},
    },
    summary="Process a validator card tap (Validator API Key)",
)
def tap_card(
    payload: ValidationTapRequest,
    request: Request,
    db: Session = Depends(get_db),
    validator: Validator = Depends(get_current_validator),
) -> JSONResponse:
    service = ValidationService(db)
    outcome = service.tap(
        payload,
        validator=validator,
        ip_address=request.client.host if request.client else None,
    )
    return JSONResponse(
        status_code=outcome.status_code,
        content=jsonable_encoder(outcome.response),
    )


@router.post(
    "/{validation_id}/confirm-release",
    response_model=ValidationResponse,
    status_code=status.HTTP_200_OK,
    summary="Confirm driver receipt of social fare and complete boarding (Validator API Key)",
)
def confirm_driver_release(
    validation_id: uuid.UUID,
    db: Session = Depends(get_db),
    validator: Validator = Depends(get_current_validator),
) -> ValidationResponse:
    service = ValidationService(db)
    return service.confirm_release(validation_id, validator=validator)


@router.post(
    "/{validation_id}/cancel",
    response_model=ValidationResponse,
    status_code=status.HTTP_200_OK,
    summary="Cancel a pending boarding validation on the validator terminal (Validator API Key)",
)
def cancel_validation(
    validation_id: uuid.UUID,
    db: Session = Depends(get_db),
    validator: Validator = Depends(get_current_validator),
) -> ValidationResponse:
    service = ValidationService(db)
    return service.cancel_validation(validation_id, validator=validator)


@router.post(
    "/sync",
    response_model=OfflineSyncResponse,
    status_code=status.HTTP_200_OK,
    summary="Reconcile a Store-and-Forward batch of offline boardings (Validator API Key)",
)
def sync_offline_validations(
    payload: OfflineSyncRequest,
    request: Request,
    db: Session = Depends(get_db),
    validator: Validator = Depends(get_current_validator),
) -> OfflineSyncResponse:
    service = ValidationService(db)
    return service.sync_offline_batch(
        payload,
        validator=validator,
        ip_address=request.client.host if request.client else None,
    )
