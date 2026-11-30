from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import ReactivationStatus
from app.models.reactivation_request import ReactivationRequest


class ReactivationRequestRepository:
    """SQLAlchemy persistence layer for 60-day inactivity reactivation requests."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_by_id(self, request_id: uuid.UUID) -> ReactivationRequest | None:
        return self._db.get(ReactivationRequest, request_id)

    def get_pending_by_card_id(
        self,
        card_id: uuid.UUID,
    ) -> ReactivationRequest | None:
        stmt = (
            select(ReactivationRequest)
            .where(
                ReactivationRequest.card_id == card_id,
                ReactivationRequest.status == ReactivationStatus.PENDING_REVIEW,
            )
            .order_by(ReactivationRequest.created_at.desc())
            .limit(1)
        )
        return self._db.execute(stmt).scalar_one_or_none()

    def list_all(
        self,
        *,
        status: ReactivationStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ReactivationRequest]:
        stmt = select(ReactivationRequest)
        if status is not None:
            stmt = stmt.where(ReactivationRequest.status == status)
        stmt = (
            stmt.order_by(
                ReactivationRequest.created_at.desc(),
                ReactivationRequest.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        )
        return list(self._db.execute(stmt).scalars().all())

    def create(self, reactivation_request: ReactivationRequest) -> ReactivationRequest:
        self._db.add(reactivation_request)
        self._db.flush()
        return reactivation_request

    def save(self, reactivation_request: ReactivationRequest) -> ReactivationRequest:
        self._db.add(reactivation_request)
        self._db.flush()
        return reactivation_request
