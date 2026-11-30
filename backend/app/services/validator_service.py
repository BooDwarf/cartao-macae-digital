from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser, ValidatorOrAdminActor
from app.core.crypto import generate_validator_api_key, get_municipal_public_key_pem
from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError
from app.models.enums import ValidatorStatus
from app.models.validator import Validator
from app.repositories.bus_line_repository import BusLineRepository
from app.repositories.card_repository import CardRepository
from app.repositories.validator_repository import ValidatorRepository
from app.schemas.validator import (
    HotlistCardEntry,
    ValidatorCreate,
    ValidatorCreateResponse,
    ValidatorHotlistResponse,
)
from app.services.audit_log_service import AuditLogService


class ValidatorService:
    """Business rules for provisioning, listing, and hotlist synchronization of Prodata validators."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._validator_repo = ValidatorRepository(db)
        self._bus_line_repo = BusLineRepository(db)
        self._card_repo = CardRepository(db)
        self._audit = AuditLogService(db)

    def create_validator(
        self,
        payload: ValidatorCreate,
        *,
        actor: AuthenticatedUser,
        ip_address: str | None = None,
    ) -> ValidatorCreateResponse:
        existing = self._validator_repo.get_by_device_code(payload.device_code)
        if existing is not None:
            raise ConflictError(
                f"Validator with device_code '{payload.device_code}' already exists.",
                code="VALIDATOR_ALREADY_EXISTS",
            )

        if payload.bus_line_id is not None:
            bus_line = self._bus_line_repo.get_by_id(payload.bus_line_id)
            if bus_line is None:
                raise NotFoundError(
                    f"Bus line '{payload.bus_line_id}' was not found.",
                    code="BUS_LINE_NOT_FOUND",
                )

        plaintext_api_key, api_key_hash = generate_validator_api_key()

        validator = Validator(
            device_code=payload.device_code,
            hardware_model=payload.hardware_model,
            bus_line_id=payload.bus_line_id,
            fleet_vehicle_code=payload.fleet_vehicle_code,
            api_key_hash=api_key_hash,
            status=payload.status,
        )

        try:
            self._validator_repo.create(validator)
            self._audit.record(
                actor_type=actor.audit_actor_type,
                actor_id=actor.subject,
                action="VALIDATOR_CREATED",
                entity_type="validator",
                entity_id=validator.id,
                details={
                    "device_code": validator.device_code,
                    "hardware_model": validator.hardware_model,
                    "bus_line_id": str(validator.bus_line_id)
                    if validator.bus_line_id
                    else None,
                    "fleet_vehicle_code": validator.fleet_vehicle_code,
                    "status": validator.status.value,
                    "actor_role": actor.role.value,
                },
                ip_address=ip_address,
            )
            self._db.commit()
        except IntegrityError as exc:
            self._db.rollback()
            raise ConflictError(
                f"Validator with device_code '{payload.device_code}' already exists.",
                code="VALIDATOR_ALREADY_EXISTS",
            ) from exc

        self._db.refresh(validator)
        return ValidatorCreateResponse(
            id=validator.id,
            device_code=validator.device_code,
            hardware_model=validator.hardware_model,
            bus_line_id=validator.bus_line_id,
            fleet_vehicle_code=validator.fleet_vehicle_code,
            status=validator.status,
            last_hotlist_sync_at=validator.last_hotlist_sync_at,
            created_at=validator.created_at,
            updated_at=validator.updated_at,
            api_key=plaintext_api_key,
        )

    def list_validators(
        self,
        *,
        status: ValidatorStatus | None = None,
        bus_line_id: uuid.UUID | None = None,
    ) -> list[Validator]:
        return self._validator_repo.list_all(status=status, bus_line_id=bus_line_id)

    def get_hotlist(
        self,
        device_code: str,
        *,
        actor: ValidatorOrAdminActor,
        since: datetime | None = None,
    ) -> ValidatorHotlistResponse:
        normalized_code = device_code.strip().upper()

        if actor.validator is not None:
            if actor.validator.device_code != normalized_code:
                raise AuthorizationError(
                    f"Authenticated validator '{actor.validator.device_code}' cannot sync hotlist for '{normalized_code}'.",
                    code="VALIDATOR_DEVICE_MISMATCH",
                )
            validator = actor.validator
        else:
            validator = self._validator_repo.get_by_device_code(normalized_code)
            if validator is None:
                raise NotFoundError(
                    f"Validator '{normalized_code}' was not found.",
                    code="VALIDATOR_NOT_FOUND",
                )

        since_utc: datetime | None = None
        if since is not None:
            since_utc = (
                since.replace(tzinfo=timezone.utc)
                if since.tzinfo is None
                else since.astimezone(timezone.utc)
            )

        synced_at = datetime.now(timezone.utc)
        validator.last_hotlist_sync_at = synced_at
        self._validator_repo.save(validator)

        blocked_cards = self._card_repo.list_hotlist_cards(since=since_utc)
        self._db.commit()

        return ValidatorHotlistResponse(
            device_code=validator.device_code,
            synced_at=synced_at,
            since=since_utc,
            municipal_public_key_pem=get_municipal_public_key_pem(),
            card_public_ids=[card.card_public_id for card in blocked_cards],
            entries=[HotlistCardEntry.model_validate(card) for card in blocked_cards],
        )
