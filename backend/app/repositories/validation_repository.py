from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import ValidationState
from app.models.validation import Validation

_ANTI_PASSBACK_STATES = (
    ValidationState.AWAITING_DRIVER_RELEASE,
    ValidationState.COMPLETED,
)


class ValidationRepository:
    """SQLAlchemy persistence layer for fare validations, anti-passback, and replay checks."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_by_id(self, validation_id: uuid.UUID) -> Validation | None:
        return self._db.get(Validation, validation_id)

    def get_by_idempotency_key(
        self,
        idempotency_key: uuid.UUID,
    ) -> Validation | None:
        stmt = select(Validation).where(Validation.idempotency_key == idempotency_key)
        return self._db.execute(stmt).scalar_one_or_none()

    def get_by_card_and_nonce(
        self,
        card_id: uuid.UUID,
        challenge_nonce: str,
    ) -> Validation | None:
        stmt = select(Validation).where(
            Validation.card_id == card_id,
            Validation.challenge_nonce == challenge_nonce,
        )
        return self._db.execute(stmt).scalar_one_or_none()

    def find_recent_antipassback(
        self,
        *,
        resident_id: uuid.UUID,
        bus_line_id: uuid.UUID,
        since: datetime,
        until: datetime | None = None,
        exclude_validator_id: uuid.UUID | None = None,
    ) -> Validation | None:
        stmt = select(Validation).where(
            Validation.resident_id == resident_id,
            Validation.bus_line_id == bus_line_id,
            Validation.state.in_(_ANTI_PASSBACK_STATES),
            Validation.tapped_at >= since,
        )
        if until is not None:
            stmt = stmt.where(Validation.tapped_at <= until)
        if exclude_validator_id is not None:
            stmt = stmt.where(Validation.validator_id != exclude_validator_id)
        stmt = stmt.order_by(Validation.tapped_at.desc()).limit(1)
        return self._db.execute(stmt).scalar_one_or_none()

    def list_by_resident(
        self,
        resident_id: uuid.UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Validation]:
        stmt = (
            select(Validation)
            .where(Validation.resident_id == resident_id)
            .order_by(
                Validation.tapped_at.desc(),
                Validation.created_at.desc(),
                Validation.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        )
        return list(self._db.execute(stmt).scalars().all())

    def create(self, validation: Validation) -> Validation:
        self._db.add(validation)
        self._db.flush()
        return validation

    def save(self, validation: Validation) -> Validation:
        self._db.add(validation)
        self._db.flush()
        return validation
