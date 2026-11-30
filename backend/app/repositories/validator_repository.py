from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import ValidatorStatus
from app.models.validator import Validator


class ValidatorRepository:
    """SQLAlchemy persistence layer for Prodata fare validator terminals."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_by_id(self, validator_id: uuid.UUID) -> Validator | None:
        return self._db.get(Validator, validator_id)

    def get_by_device_code(self, device_code: str) -> Validator | None:
        stmt = select(Validator).where(Validator.device_code == device_code)
        return self._db.execute(stmt).scalar_one_or_none()

    def get_by_api_key_hash(self, api_key_hash: str) -> Validator | None:
        stmt = select(Validator).where(Validator.api_key_hash == api_key_hash)
        return self._db.execute(stmt).scalar_one_or_none()

    def list_all(
        self,
        *,
        status: ValidatorStatus | None = None,
        bus_line_id: uuid.UUID | None = None,
    ) -> list[Validator]:
        stmt = select(Validator)
        if status is not None:
            stmt = stmt.where(Validator.status == status)
        if bus_line_id is not None:
            stmt = stmt.where(Validator.bus_line_id == bus_line_id)
        stmt = stmt.order_by(Validator.device_code.asc())
        return list(self._db.execute(stmt).scalars().all())

    def create(self, validator: Validator) -> Validator:
        self._db.add(validator)
        self._db.flush()
        return validator

    def save(self, validator: Validator) -> Validator:
        self._db.add(validator)
        self._db.flush()
        return validator
