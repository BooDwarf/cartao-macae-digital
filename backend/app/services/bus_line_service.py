from __future__ import annotations

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser
from app.core.exceptions import ConflictError
from app.models.bus_line import BusLine
from app.repositories.bus_line_repository import BusLineRepository
from app.schemas.bus_line import BusLineCreate
from app.services.audit_log_service import AuditLogService


class BusLineService:
    """Business rules for managing SIT Macaé bus lines and full fares."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._repo = BusLineRepository(db)
        self._audit = AuditLogService(db)

    def create_bus_line(
        self,
        payload: BusLineCreate,
        *,
        actor: AuthenticatedUser,
        ip_address: str | None = None,
    ) -> BusLine:
        existing = self._repo.get_by_code(payload.code)
        if existing is not None:
            raise ConflictError(
                f"Bus line with code '{payload.code}' already exists.",
                code="BUS_LINE_ALREADY_EXISTS",
            )

        bus_line = BusLine(
            code=payload.code,
            name=payload.name,
            full_fare_brl=payload.full_fare_brl,
            is_active=payload.is_active,
        )

        try:
            self._repo.create(bus_line)
            self._audit.record(
                actor_type=actor.audit_actor_type,
                actor_id=actor.subject,
                action="BUS_LINE_CREATED",
                entity_type="bus_line",
                entity_id=bus_line.id,
                details={
                    "code": bus_line.code,
                    "name": bus_line.name,
                    "full_fare_brl": str(bus_line.full_fare_brl),
                    "is_active": bus_line.is_active,
                    "actor_role": actor.role.value,
                },
                ip_address=ip_address,
            )
            self._db.commit()
        except IntegrityError as exc:
            self._db.rollback()
            raise ConflictError(
                f"Bus line with code '{payload.code}' already exists.",
                code="BUS_LINE_ALREADY_EXISTS",
            ) from exc

        self._db.refresh(bus_line)
        return bus_line

    def list_bus_lines(self, *, is_active: bool | None = None) -> list[BusLine]:
        return self._repo.list_all(is_active=is_active)
