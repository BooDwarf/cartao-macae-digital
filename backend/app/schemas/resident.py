from __future__ import annotations

import uuid
from datetime import date, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import ResidentStatus, SanctionStatus

_APPLICABLE_SANCTIONS = frozenset(
    {
        SanctionStatus.WARNING,
        SanctionStatus.SUSPENDED,
        SanctionStatus.PERMANENTLY_BANNED,
    }
)


class ResidentCreate(BaseModel):
    """Payload to register a municipal resident in the Macaé Cidadão program."""

    cpf: str = Field(
        ...,
        min_length=11,
        max_length=18,
        description="Brazilian CPF (11 digits, with or without punctuation).",
        examples=["52998224725"],
    )
    full_name: str = Field(
        ...,
        min_length=3,
        max_length=150,
        examples=["Maria Clara Silva"],
    )
    residence_proof_issued_at: date = Field(
        ...,
        description="Issue date of the Macaé proof of residence (must be <= 90 days old and not in the future).",
    )

    @field_validator("full_name")
    @classmethod
    def normalize_full_name(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if len(cleaned) < 3:
            raise ValueError("Resident full_name must have at least 3 characters.")
        return cleaned


class ResidentApproveRequest(BaseModel):
    """Optional administrative notes attached to a Casa do Cartão approval."""

    notes: str | None = Field(
        default=None,
        max_length=500,
        examples=["Comprovante de residência conferido presencialmente na Casa do Cartão."],
    )


class ResidentSanctionRequest(BaseModel):
    """Payload to apply a progressive sanction under Municipal Decree 081/2018."""

    sanction_status: SanctionStatus = Field(
        ...,
        description="Sanction to apply: WARNING, SUSPENDED, or PERMANENTLY_BANNED.",
        examples=[SanctionStatus.SUSPENDED],
    )
    reason: str | None = Field(
        default=None,
        max_length=500,
        examples=["Uso indevido por terceiros identificado em auditoria."],
    )

    @field_validator("sanction_status")
    @classmethod
    def validate_applicable_sanction(cls, value: SanctionStatus) -> SanctionStatus:
        if value not in _APPLICABLE_SANCTIONS:
            raise ValueError(
                "sanction_status must be one of: WARNING, SUSPENDED, PERMANENTLY_BANNED."
            )
        return value


class ResidentResponse(BaseModel):
    """LGPD-compliant representation of a resident (never exposes plaintext CPF or hashes)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    cpf_masked: str
    full_name: str
    status: ResidentStatus
    sanction_status: SanctionStatus
    residence_proof_issued_at: date
    last_benefit_used_at: datetime | None
    created_at: datetime
    updated_at: datetime
