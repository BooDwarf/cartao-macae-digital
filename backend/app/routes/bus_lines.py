from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser, require_admin
from app.core.database import get_db
from app.schemas.bus_line import BusLineCreate, BusLineResponse
from app.services.bus_line_service import BusLineService

router = APIRouter(prefix="/bus-lines", tags=["Bus Lines"])


@router.post(
    "",
    response_model=BusLineResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a SIT Macaé bus line (Admin)",
)
def create_bus_line(
    payload: BusLineCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_admin),
) -> BusLineResponse:
    service = BusLineService(db)
    bus_line = service.create_bus_line(
        payload,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
    )
    return BusLineResponse.model_validate(bus_line)


@router.get(
    "",
    response_model=list[BusLineResponse],
    status_code=status.HTTP_200_OK,
    summary="List SIT Macaé bus lines",
)
def list_bus_lines(
    is_active: bool | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[BusLineResponse]:
    service = BusLineService(db)
    bus_lines = service.list_bus_lines(is_active=is_active)
    return [BusLineResponse.model_validate(item) for item in bus_lines]
