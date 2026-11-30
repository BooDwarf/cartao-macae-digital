from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class BusLineCreate(BaseModel):
    """Payload to register a SIT Macaé bus line."""

    code: str = Field(
        ...,
        min_length=1,
        max_length=20,
        examples=["T11"],
    )
    name: str = Field(
        ...,
        min_length=2,
        max_length=120,
        examples=["Terminal Central x Cavaleiros"],
    )
    full_fare_brl: Decimal = Field(
        ...,
        ge=Decimal("0.00"),
        max_digits=10,
        decimal_places=2,
        examples=[Decimal("7.00")],
    )
    is_active: bool = True

    @field_validator("code")
    @classmethod
    def normalize_code(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not cleaned:
            raise ValueError("Bus line code cannot be blank.")
        return cleaned

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Bus line name must have at least 2 characters.")
        return cleaned


class BusLineResponse(BaseModel):
    """Public representation of a SIT Macaé bus line."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    code: str
    name: str
    full_fare_brl: Decimal
    is_active: bool
    created_at: datetime
    updated_at: datetime
