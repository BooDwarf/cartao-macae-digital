from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum as SAEnum,
    ForeignKey,
    Index,
    Numeric,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import SyncStatus, ValidationState

if TYPE_CHECKING:
    from app.models.bus_line import BusLine
    from app.models.card import Card
    from app.models.resident import Resident
    from app.models.validator import Validator


class Validation(Base):
    """Immutable boarding audit trail for subsidy accounting, anti-passback, and replay protection."""

    __tablename__ = "validations"
    __table_args__ = (
        UniqueConstraint(
            "card_id",
            "challenge_nonce",
            name="uq_validations_card_id_challenge_nonce",
        ),
        Index(
            "ix_validations_antipassback",
            "resident_id",
            "bus_line_id",
            "tapped_at",
        ),
        CheckConstraint(
            "full_fare_snapshot_brl >= 0",
            name="full_fare_snapshot_non_negative",
        ),
        CheckConstraint(
            "passenger_paid_brl >= 0",
            name="passenger_paid_non_negative",
        ),
        CheckConstraint(
            "municipal_subsidy_brl >= 0",
            name="municipal_subsidy_non_negative",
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
    card_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("cards.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    bus_line_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("bus_lines.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    validator_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("validators.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    idempotency_key: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=False,
        unique=True,
        index=True,
    )
    challenge_nonce: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    state: Mapped[ValidationState] = mapped_column(
        SAEnum(ValidationState, name="validation_state_enum", native_enum=True),
        nullable=False,
        default=ValidationState.AWAITING_DRIVER_RELEASE,
        server_default=ValidationState.AWAITING_DRIVER_RELEASE.value,
        index=True,
    )
    denial_reason: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )
    full_fare_snapshot_brl: Mapped[Decimal] = mapped_column(
        Numeric(10, 2),
        nullable=False,
    )
    passenger_paid_brl: Mapped[Decimal] = mapped_column(
        Numeric(10, 2),
        nullable=False,
        default=Decimal("0.00"),
        server_default=text("0.00"),
    )
    municipal_subsidy_brl: Mapped[Decimal] = mapped_column(
        Numeric(10, 2),
        nullable=False,
        default=Decimal("0.00"),
        server_default=text("0.00"),
    )
    sync_status: Mapped[SyncStatus] = mapped_column(
        SAEnum(SyncStatus, name="sync_status_enum", native_enum=True),
        nullable=False,
        default=SyncStatus.ONLINE,
        server_default=SyncStatus.ONLINE.value,
    )
    fraud_flag: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
        index=True,
    )
    tapped_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    resident: Mapped[Resident] = relationship(back_populates="validations")
    card: Mapped[Card] = relationship(back_populates="validations")
    bus_line: Mapped[BusLine] = relationship(back_populates="validations")
    validator: Mapped[Validator] = relationship(back_populates="validations")
