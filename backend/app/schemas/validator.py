from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import CardStatus, ValidatorStatus


class ValidatorCreate(BaseModel):
    """Payload to register a Prodata fare validator terminal."""

    device_code: str = Field(
        ...,
        min_length=2,
        max_length=64,
        examples=["SIT-PRODATA-042"],
    )
    hardware_model: str = Field(
        default="APD Prodata",
        min_length=2,
        max_length=80,
        examples=["APD Prodata"],
    )
    bus_line_id: uuid.UUID | None = Field(
        default=None,
        description="Optional SIT Macaé bus line currently assigned to this validator.",
    )
    fleet_vehicle_code: str | None = Field(
        default=None,
        max_length=32,
        examples=["BUS-1042"],
    )
    status: ValidatorStatus = ValidatorStatus.ACTIVE

    @field_validator("device_code")
    @classmethod
    def normalize_device_code(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if len(cleaned) < 2:
            raise ValueError("Validator device_code must have at least 2 characters.")
        return cleaned

    @field_validator("hardware_model")
    @classmethod
    def normalize_hardware_model(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Validator hardware_model cannot be blank.")
        return cleaned

    @field_validator("fleet_vehicle_code")
    @classmethod
    def normalize_fleet_vehicle_code(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().upper()
        return cleaned or None


class ValidatorResponse(BaseModel):
    """Representation of a Prodata validator terminal (never exposes api_key_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    device_code: str
    hardware_model: str
    bus_line_id: uuid.UUID | None
    fleet_vehicle_code: str | None
    status: ValidatorStatus
    last_hotlist_sync_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ValidatorCreateResponse(ValidatorResponse):
    """Creation response returning the plaintext api_key a single time."""

    api_key: str = Field(
        ...,
        description="Plaintext API key returned only once at creation. Store it securely.",
    )


class HotlistCardEntry(BaseModel):
    """Metadata for a blocked card included in a validator hotlist sync."""

    model_config = ConfigDict(from_attributes=True)

    card_public_id: str
    status: CardStatus
    revoked_at: datetime | None
    updated_at: datetime


class ValidatorHotlistResponse(BaseModel):
    """Offline verification bundle returned by GET /validators/{device_code}/hotlist."""

    device_code: str
    synced_at: datetime
    since: datetime | None
    municipal_public_key_pem: str
    card_public_ids: list[str]
    entries: list[HotlistCardEntry]
