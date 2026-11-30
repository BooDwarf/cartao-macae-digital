from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import TYPE_CHECKING

from sqlalchemy import Date, DateTime, Enum as SAEnum, String, Text, func
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import ResidentStatus, SanctionStatus

if TYPE_CHECKING:
    from app.models.card import Card
    from app.models.reactivation_request import ReactivationRequest
    from app.models.validation import Validation


class Resident(Base):
    """Official municipal resident registry for the Macaé Cidadão social fare program."""

    __tablename__ = "residents"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    cpf_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        index=True,
    )
    cpf_encrypted: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    full_name: Mapped[str] = mapped_column(
        String(150),
        nullable=False,
    )
    status: Mapped[ResidentStatus] = mapped_column(
        SAEnum(ResidentStatus, name="resident_status_enum", native_enum=True),
        nullable=False,
        default=ResidentStatus.PENDING_APPROVAL,
        server_default=ResidentStatus.PENDING_APPROVAL.value,
        index=True,
    )
    sanction_status: Mapped[SanctionStatus] = mapped_column(
        SAEnum(SanctionStatus, name="sanction_status_enum", native_enum=True),
        nullable=False,
        default=SanctionStatus.NONE,
        server_default=SanctionStatus.NONE.value,
    )
    residence_proof_issued_at: Mapped[date] = mapped_column(
        Date,
        nullable=False,
    )
    last_benefit_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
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

    cards: Mapped[list[Card]] = relationship(
        back_populates="resident",
        cascade="save-update, merge",
    )
    validations: Mapped[list[Validation]] = relationship(
        back_populates="resident",
        cascade="save-update, merge",
    )
    reactivation_requests: Mapped[list[ReactivationRequest]] = relationship(
        back_populates="resident",
        cascade="save-update, merge",
    )
