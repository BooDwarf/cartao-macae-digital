from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models.card import Card
from app.models.enums import CardStatus, CardType


class CardRepository:
    """SQLAlchemy persistence layer for physical and digital Macaé Cidadão cards."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_by_id(self, card_id: uuid.UUID) -> Card | None:
        return self._db.get(Card, card_id)

    def get_by_public_id(self, card_public_id: str) -> Card | None:
        stmt = select(Card).where(Card.card_public_id == card_public_id)
        return self._db.execute(stmt).scalar_one_or_none()

    def list_non_revoked_digital_by_resident(
        self,
        resident_id: uuid.UUID,
    ) -> list[Card]:
        stmt = (
            select(Card)
            .where(
                Card.resident_id == resident_id,
                Card.card_type == CardType.DIGITAL,
                Card.status != CardStatus.REVOKED,
            )
            .order_by(Card.created_at.asc())
        )
        return list(self._db.execute(stmt).scalars().all())

    def list_active_by_resident(self, resident_id: uuid.UUID) -> list[Card]:
        stmt = (
            select(Card)
            .where(
                Card.resident_id == resident_id,
                Card.status == CardStatus.ACTIVE,
            )
            .order_by(Card.created_at.asc())
        )
        return list(self._db.execute(stmt).scalars().all())

    def list_hotlist_cards(
        self,
        *,
        since: datetime | None = None,
    ) -> list[Card]:
        stmt = select(Card).where(
            Card.status.in_([CardStatus.REVOKED, CardStatus.INACTIVE_LOCKED])
        )
        if since is not None:
            stmt = stmt.where(
                or_(
                    Card.revoked_at >= since,
                    Card.updated_at >= since,
                )
            )
        stmt = stmt.order_by(Card.updated_at.asc(), Card.card_public_id.asc())
        return list(self._db.execute(stmt).scalars().all())

    def create(self, card: Card) -> Card:
        self._db.add(card)
        self._db.flush()
        return card

    def save(self, card: Card) -> Card:
        self._db.add(card)
        self._db.flush()
        return card
