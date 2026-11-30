from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.resident import Resident


class ResidentRepository:
    """SQLAlchemy persistence layer for municipal residents."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_by_id(self, resident_id: uuid.UUID) -> Resident | None:
        return self._db.get(Resident, resident_id)

    def get_by_cpf_hash(self, cpf_hash: str) -> Resident | None:
        stmt = select(Resident).where(Resident.cpf_hash == cpf_hash)
        return self._db.execute(stmt).scalar_one_or_none()

    def create(self, resident: Resident) -> Resident:
        self._db.add(resident)
        self._db.flush()
        return resident

    def save(self, resident: Resident) -> Resident:
        self._db.add(resident)
        self._db.flush()
        return resident
