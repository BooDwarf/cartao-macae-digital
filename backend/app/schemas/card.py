from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import CardStatus, CardType


class PhysicalCardCreate(BaseModel):
    """Payload to issue a physical Macaé Cidadão card at Casa do Cartão."""

    resident_id: uuid.UUID = Field(
        ...,
        description="UUID of an ACTIVE municipal resident.",
    )
    card_public_id: str | None = Field(
        default=None,
        min_length=4,
        max_length=32,
        description="Optional pre-printed card identifier (auto-generated as MAC-XXXXXX when omitted).",
        examples=["MAC-9F3A21"],
    )

    @field_validator("card_public_id")
    @classmethod
    def normalize_card_public_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().upper()
        if not cleaned:
            return None
        if len(cleaned) < 4:
            raise ValueError("card_public_id must have at least 4 characters.")
        return cleaned


class DigitalCardProvisionRequest(BaseModel):
    """Payload to provision an offline-capable ECDSA P-256 digital card (Device Binding)."""

    resident_id: uuid.UUID | None = Field(
        default=None,
        description="Resident UUID. Required when called by ADMIN; optional for RESIDENT (inferred from JWT).",
    )
    public_key_pem: str = Field(
        ...,
        min_length=32,
        description="Device ECDSA P-256 (SECP256R1) public key in SPKI PEM format.",
    )
    device_model: str = Field(
        ...,
        min_length=2,
        max_length=120,
        examples=["iPhone 15 Pro"],
    )

    @field_validator("device_model")
    @classmethod
    def normalize_device_model(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if len(cleaned) < 2:
            raise ValueError("device_model must have at least 2 characters.")
        return cleaned


class CardRevokeRequest(BaseModel):
    """Optional audit reason when revoking a card."""

    reason: str | None = Field(
        default=None,
        max_length=500,
        examples=["Aparelho roubado ou extraviado."],
    )


class CardResponse(BaseModel):
    """Representation of a physical or digital fare credential."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    resident_id: uuid.UUID
    card_public_id: str
    card_type: CardType
    device_model: str | None
    lease_expires_at: datetime | None
    status: CardStatus
    revoked_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime
    updated_at: datetime


class LeaseCertificatePayload(BaseModel):
    """Claims embedded inside the ES256-signed municipal Lease certificate."""

    card_public_id: str
    resident_token_hash: str
    user_public_key_pem: str
    lease_expires_at: datetime


class CardLeaseResponse(CardResponse):
    """Digital card provisioning/renewal response including the signed offline Lease certificate."""

    lease_certificate: str = Field(
        ...,
        description="Compact ES256 (ECDSA P-256) Lease certificate signed by the municipal private key.",
    )
    lease_payload: LeaseCertificatePayload
    municipal_public_key_pem: str = Field(
        ...,
        description="Municipal ECDSA P-256 SPKI public key used to verify the Lease certificate.",
    )
    revoked_previous_card_ids: list[uuid.UUID] = Field(
        default_factory=list,
        description="IDs of previous DIGITAL cards automatically revoked by Device Binding.",
    )
