from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import ValidatorStatus

if TYPE_CHECKING:
    from app.models.bus_line import BusLine
    from app.models.validation import Validation


class Validator(Base):
    """Prodata fare validator terminals installed on SIT Macaé buses."""

    __tablename__ = "validators"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    device_code: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        index=True,
    )
    hardware_model: Mapped[str] = mapped_column(
        String(80),
        nullable=False,
        default="APD Prodata",
        server_default="APD Prodata",
    )
    bus_line_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("bus_lines.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    fleet_vehicle_code: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )
    api_key_hash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
    status: Mapped[ValidatorStatus] = mapped_column(
        SAEnum(ValidatorStatus, name="validator_status_enum", native_enum=True),
        nullable=False,
        default=ValidatorStatus.ACTIVE,
        server_default=ValidatorStatus.ACTIVE.value,
        index=True,
    )
    last_hotlist_sync_at: Mapped[datetime | None] = mapped_column(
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

    bus_line: Mapped[BusLine | None] = relationship(back_populates="validators")
    validations: Mapped[list[Validation]] = relationship(back_populates="validator")
