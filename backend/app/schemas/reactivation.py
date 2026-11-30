from __future__ import annotations

import uuid
from datetime import date, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import ReactivationStatus

_REVIEW_DECISIONS = frozenset(
    {
        ReactivationStatus.APPROVED,
        ReactivationStatus.REJECTED,
    }
)


class ReactivationRequestCreate(BaseModel):
    """Payload to request assisted reactivation for a card locked after 60 days of inactivity."""

    new_proof_issued_at: date = Field(
        ...,
        description="Issue date of the updated Macaé proof of residence (<= 90 days old and not in the future).",
    )
    proof_document_url: str = Field(
        ...,
        min_length=5,
        max_length=2048,
        examples=["https://storage.macae.rj.gov.br/comprovantes/2026-11-residencia.pdf"],
    )

    @field_validator("proof_document_url")
    @classmethod
    def normalize_proof_document_url(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("proof_document_url must be a valid non-empty URL or path.")
        return cleaned


class ReactivationReviewRequest(BaseModel):
    """Operator/Admin decision payload for a pending reactivation request."""

    decision: ReactivationStatus = Field(
        ...,
        description="Human review decision: APPROVED or REJECTED.",
        examples=[ReactivationStatus.APPROVED],
    )
    review_notes: str | None = Field(
        default=None,
        max_length=1000,
        examples=["Comprovante de residência conferido e válido."],
    )

    @field_validator("decision")
    @classmethod
    def validate_decision(cls, value: ReactivationStatus) -> ReactivationStatus:
        if value not in _REVIEW_DECISIONS:
            raise ValueError("decision must be either APPROVED or REJECTED.")
        return value


class ReactivationRequestResponse(BaseModel):
    """Representation of a Casa do Cartão reactivation review item."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    resident_id: uuid.UUID
    card_id: uuid.UUID
    new_proof_issued_at: date
    proof_document_url: str
    status: ReactivationStatus
    reviewed_by_operator: str | None
    review_notes: str | None
    created_at: datetime
    reviewed_at: datetime | None
