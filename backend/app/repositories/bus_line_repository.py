from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.bus_line import BusLine


class BusLineRepository:
    """SQLAlchemy persistence layer for SIT Macaé bus lines."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_by_id(self, bus_line_id: uuid.UUID) -> BusLine | None:
        return self._db.get(BusLine, bus_line_id)

    def get_by_code(self, code: str) -> BusLine | None:
        stmt = select(BusLine).where(BusLine.code == code)
        return self._db.execute(stmt).scalar_one_or_none()

    def list_all(self, *, is_active: bool | None = None) -> list[BusLine]:
        stmt = select(BusLine)
        if is_active is not None:
            stmt = stmt.where(BusLine.is_active.is_(is_active))
        stmt = stmt.order_by(BusLine.code.asc())
        return list(self._db.execute(stmt).scalars().all())

    def create(self, bus_line: BusLine) -> BusLine:
        self._db.add(bus_line)
        self._db.flush()
        return bus_line
