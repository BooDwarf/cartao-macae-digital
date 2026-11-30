from __future__ import annotations

import uuid
from datetime import date, datetime, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser, UserRole, resolve_actor_resident_id
from app.core.exceptions import (
    AuthorizationError,
    ConflictError,
    DomainValidationError,
    NotFoundError,
)
from app.models.enums import (
    CardStatus,
    ReactivationStatus,
    ResidentStatus,
    SanctionStatus,
)
from app.models.reactivation_request import ReactivationRequest
from app.repositories.card_repository import CardRepository
from app.repositories.reactivation_request_repository import (
    ReactivationRequestRepository,
)
from app.repositories.resident_repository import ResidentRepository
from app.schemas.reactivation import (
    ReactivationRequestCreate,
    ReactivationRequestResponse,
    ReactivationReviewRequest,
)
from app.services.audit_log_service import AuditLogService
from app.services.resident_service import RESIDENCE_PROOF_MAX_AGE_DAYS

_BLOCKING_SANCTIONS = frozenset(
    {
        SanctionStatus.SUSPENDED,
        SanctionStatus.PERMANENTLY_BANNED,
    }
)
_REVIEW_DECISIONS = frozenset(
    {
        ReactivationStatus.APPROVED,
        ReactivationStatus.REJECTED,
    }
)


class ReactivationService:
    """Domain service for 60-day inactivity assisted reactivation requests and human review."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._reactivation_repo = ReactivationRequestRepository(db)
        self._card_repo = CardRepository(db)
        self._resident_repo = ResidentRepository(db)
        self._audit = AuditLogService(db)

    @staticmethod
    def _validate_proof_issued_at(
        issued_at: date,
        *,
        today: date | None = None,
    ) -> None:
        reference_date = today or date.today()
        if issued_at > reference_date:
            raise DomainValidationError(
                "new_proof_issued_at cannot be in the future.",
                code="RESIDENCE_PROOF_FUTURE_DATE",
            )
        age_days = (reference_date - issued_at).days
        if age_days > RESIDENCE_PROOF_MAX_AGE_DAYS:
            raise DomainValidationError(
                f"new_proof_issued_at is expired ({age_days} days old; maximum allowed is {RESIDENCE_PROOF_MAX_AGE_DAYS} days).",
                code="RESIDENCE_PROOF_EXPIRED",
            )

    def create_request(
        self,
        card_id: uuid.UUID,
        payload: ReactivationRequestCreate,
        *,
        actor: AuthenticatedUser,
        ip_address: str | None = None,
    ) -> ReactivationRequestResponse:
        card = self._card_repo.get_by_id(card_id)
        if card is None:
            raise NotFoundError(
                f"Card '{card_id}' was not found.",
                code="CARD_NOT_FOUND",
            )

        if actor.role == UserRole.RESIDENT:
            actor_resident_id = resolve_actor_resident_id(actor)
            if card.resident_id != actor_resident_id:
                raise AuthorizationError(
                    "Residents can only request reactivation for their own cards.",
                    code="CARD_OWNERSHIP_REQUIRED",
                )

        if card.status != CardStatus.INACTIVE_LOCKED:
            raise ConflictError(
                f"Reactivation requests are only allowed for INACTIVE_LOCKED cards (current status: '{card.status.value}').",
                code="CARD_NOT_INACTIVE_LOCKED",
            )

        self._validate_proof_issued_at(payload.new_proof_issued_at)

        existing_pending = self._reactivation_repo.get_pending_by_card_id(card.id)
        if existing_pending is not None:
            raise ConflictError(
                f"Card '{card.card_public_id}' already has a pending reactivation request.",
                code="REACTIVATION_REQUEST_ALREADY_PENDING",
            )

        request_entry = ReactivationRequest(
            resident_id=card.resident_id,
            card_id=card.id,
            new_proof_issued_at=payload.new_proof_issued_at,
            proof_document_url=payload.proof_document_url,
            status=ReactivationStatus.PENDING_REVIEW,
        )

        self._reactivation_repo.create(request_entry)
        self._audit.record(
            actor_type=actor.audit_actor_type,
            actor_id=actor.subject,
            action="REACTIVATION_REQUESTED",
            entity_type="reactivation_request",
            entity_id=request_entry.id,
            details={
                "resident_id": str(card.resident_id),
                "card_id": str(card.id),
                "card_public_id": card.card_public_id,
                "new_proof_issued_at": payload.new_proof_issued_at.isoformat(),
                "actor_role": actor.role.value,
            },
            ip_address=ip_address,
        )
        self._db.commit()
        self._db.refresh(request_entry)
        return ReactivationRequestResponse.model_validate(request_entry)

    def list_requests(
        self,
        *,
        status: ReactivationStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ReactivationRequestResponse]:
        items = self._reactivation_repo.list_all(
            status=status,
            limit=limit,
            offset=offset,
        )
        return [ReactivationRequestResponse.model_validate(item) for item in items]

    def review_request(
        self,
        request_id: uuid.UUID,
        payload: ReactivationReviewRequest,
        *,
        actor: AuthenticatedUser,
        ip_address: str | None = None,
    ) -> ReactivationRequestResponse:
        if payload.decision not in _REVIEW_DECISIONS:
            raise DomainValidationError(
                "decision must be either APPROVED or REJECTED.",
                code="INVALID_REACTIVATION_DECISION",
            )

        request_entry = self._reactivation_repo.get_by_id(request_id)
        if request_entry is None:
            raise NotFoundError(
                f"Reactivation request '{request_id}' was not found.",
                code="REACTIVATION_REQUEST_NOT_FOUND",
            )

        if request_entry.status != ReactivationStatus.PENDING_REVIEW:
            raise ConflictError(
                f"Reactivation request '{request_id}' has already been reviewed (status: '{request_entry.status.value}').",
                code="REACTIVATION_ALREADY_REVIEWED",
            )

        card = self._card_repo.get_by_id(request_entry.card_id)
        if card is None:
            raise NotFoundError(
                f"Card '{request_entry.card_id}' was not found.",
                code="CARD_NOT_FOUND",
            )

        resident = self._resident_repo.get_by_id(request_entry.resident_id)
        if resident is None:
            raise NotFoundError(
                f"Resident '{request_entry.resident_id}' was not found.",
                code="RESIDENT_NOT_FOUND",
            )

        now = datetime.now(timezone.utc)
        request_entry.status = payload.decision
        request_entry.reviewed_by_operator = actor.subject
        request_entry.review_notes = payload.review_notes
        request_entry.reviewed_at = now

        if payload.decision == ReactivationStatus.APPROVED:
            if card.status != CardStatus.INACTIVE_LOCKED:
                raise ConflictError(
                    f"Cannot approve reactivation because card '{card.card_public_id}' is '{card.status.value}'.",
                    code="CARD_NOT_INACTIVE_LOCKED",
                )
            if (
                resident.status != ResidentStatus.ACTIVE
                or resident.sanction_status in _BLOCKING_SANCTIONS
            ):
                raise ConflictError(
                    f"Cannot approve reactivation for resident '{resident.id}' with status '{resident.status.value}' and sanction '{resident.sanction_status.value}'.",
                    code="RESIDENT_NOT_ACTIVE",
                )

            resident.residence_proof_issued_at = request_entry.new_proof_issued_at
            resident.last_benefit_used_at = now
            card.status = CardStatus.ACTIVE
            self._resident_repo.save(resident)
            self._card_repo.save(card)

        self._reactivation_repo.save(request_entry)
        self._audit.record(
            actor_type=actor.audit_actor_type,
            actor_id=actor.subject,
            action=(
                "REACTIVATION_APPROVED"
                if payload.decision == ReactivationStatus.APPROVED
                else "REACTIVATION_REJECTED"
            ),
            entity_type="reactivation_request",
            entity_id=request_entry.id,
            details={
                "resident_id": str(resident.id),
                "card_id": str(card.id),
                "card_public_id": card.card_public_id,
                "decision": payload.decision.value,
                "new_proof_issued_at": request_entry.new_proof_issued_at.isoformat(),
                "card_status_after": card.status.value,
                "review_notes": payload.review_notes,
                "actor_role": actor.role.value,
            },
            ip_address=ip_address,
        )

        try:
            self._db.commit()
        except IntegrityError as exc:
            self._db.rollback()
            raise ConflictError(
                "Cannot unlock digital card because another ACTIVE digital card already exists for this resident.",
                code="ACTIVE_DIGITAL_CARD_CONFLICT",
            ) from exc

        self._db.refresh(request_entry)
        return ReactivationRequestResponse.model_validate(request_entry)
