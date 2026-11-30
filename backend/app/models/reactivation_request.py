from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import TYPE_CHECKING

from sqlalchemy import Date, DateTime, Enum as SAEnum, ForeignKey, String, Text, func
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import ReactivationStatus

if TYPE_CHECKING:
    from app.models.card import Card
    from app.models.resident import Resident


class ReactivationRequest(Base):
    """Casa do Cartão human review queue for unlocking cards locked after 60 days of inactivity."""

    __tablename__ = "reactivation_requests"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    resident_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("residents.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    card_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("cards.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    new_proof_issued_at: Mapped[date] = mapped_column(
        Date,
        nullable=False,
    )
    proof_document_url: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    status: Mapped[ReactivationStatus] = mapped_column(
        SAEnum(ReactivationStatus, name="reactivation_status_enum", native_enum=True),
        nullable=False,
        default=ReactivationStatus.PENDING_REVIEW,
        server_default=ReactivationStatus.PENDING_REVIEW.value,
        index=True,
    )
    reviewed_by_operator: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )
    review_notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    resident: Mapped[Resident] = relationship(back_populates="reactivation_requests")
    card: Mapped[Card] = relationship(back_populates="reactivation_requests")
