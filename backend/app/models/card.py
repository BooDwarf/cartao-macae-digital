from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, Index, String, Text, func, text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import CardStatus, CardType

if TYPE_CHECKING:
    from app.models.reactivation_request import ReactivationRequest
    from app.models.resident import Resident
    from app.models.validation import Validation


class Card(Base):
    """Physical and digital fare credentials linked to a resident (coexistence + device binding)."""

    __tablename__ = "cards"
    __table_args__ = (
        Index(
            "uq_cards_one_active_digital_per_resident",
            "resident_id",
            unique=True,
            postgresql_where=text("card_type = 'DIGITAL' AND status = 'ACTIVE'"),
        ),
    )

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
    card_public_id: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        unique=True,
        index=True,
    )
    card_type: Mapped[CardType] = mapped_column(
        SAEnum(CardType, name="card_type_enum", native_enum=True),
        nullable=False,
    )
    public_key_pem: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    device_model: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    status: Mapped[CardStatus] = mapped_column(
        SAEnum(CardStatus, name="card_status_enum", native_enum=True),
        nullable=False,
        default=CardStatus.ACTIVE,
        server_default=CardStatus.ACTIVE.value,
        index=True,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )
    last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    resident: Mapped[Resident] = relationship(back_populates="cards")
    validations: Mapped[list[Validation]] = relationship(
        back_populates="card",
        cascade="save-update, merge",
    )
    reactivation_requests: Mapped[list[ReactivationRequest]] = relationship(
        back_populates="card",
        cascade="save-update, merge",
    )
