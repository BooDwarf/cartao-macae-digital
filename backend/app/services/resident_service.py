from __future__ import annotations

import uuid
from datetime import date

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import lgpd
from app.core.auth import AuthenticatedUser
from app.core.exceptions import ConflictError, DomainValidationError, NotFoundError
from app.models.enums import AuditActorType, ResidentStatus, SanctionStatus
from app.models.resident import Resident
from app.repositories.resident_repository import ResidentRepository
from app.schemas.resident import (
    ResidentCreate,
    ResidentResponse,
    ResidentSanctionRequest,
)
from app.services.audit_log_service import AuditLogService

RESIDENCE_PROOF_MAX_AGE_DAYS = 90
_SUSPENDING_SANCTIONS = frozenset(
    {
        SanctionStatus.SUSPENDED,
        SanctionStatus.PERMANENTLY_BANNED,
    }
)
_APPLICABLE_SANCTIONS = frozenset(
    {
        SanctionStatus.WARNING,
        SanctionStatus.SUSPENDED,
        SanctionStatus.PERMANENTLY_BANNED,
    }
)


class ResidentService:
    """Domain service for Macaé Cidadão resident registration, approval, and sanctions."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._repo = ResidentRepository(db)
        self._audit = AuditLogService(db)

    @staticmethod
    def _to_response(resident: Resident, *, cpf_masked: str | None = None) -> ResidentResponse:
        masked = cpf_masked
        if masked is None:
            decrypted_cpf = lgpd.decrypt_cpf(resident.cpf_encrypted)
            masked = lgpd.mask_cpf(decrypted_cpf)
        return ResidentResponse(
            id=resident.id,
            cpf_masked=masked,
            full_name=resident.full_name,
            status=resident.status,
            sanction_status=resident.sanction_status,
            residence_proof_issued_at=resident.residence_proof_issued_at,
            last_benefit_used_at=resident.last_benefit_used_at,
            created_at=resident.created_at,
            updated_at=resident.updated_at,
        )

    @staticmethod
    def _validate_residence_proof_date(issued_at: date, *, today: date | None = None) -> None:
        reference_date = today or date.today()
        if issued_at > reference_date:
            raise DomainValidationError(
                "residence_proof_issued_at cannot be in the future.",
                code="RESIDENCE_PROOF_FUTURE_DATE",
            )
        age_days = (reference_date - issued_at).days
        if age_days > RESIDENCE_PROOF_MAX_AGE_DAYS:
            raise DomainValidationError(
                f"residence_proof_issued_at is expired ({age_days} days old; maximum allowed is {RESIDENCE_PROOF_MAX_AGE_DAYS} days).",
                code="RESIDENCE_PROOF_EXPIRED",
            )

    def register_resident(
        self,
        payload: ResidentCreate,
        *,
        ip_address: str | None = None,
    ) -> ResidentResponse:
        try:
            normalized_cpf = lgpd.validate_cpf(payload.cpf)
        except ValueError as exc:
            raise DomainValidationError(str(exc), code="INVALID_CPF") from exc

        self._validate_residence_proof_date(payload.residence_proof_issued_at)

        cpf_hash = lgpd.hash_cpf(normalized_cpf)
        existing = self._repo.get_by_cpf_hash(cpf_hash)
        if existing is not None:
            raise ConflictError(
                "A resident with this CPF is already registered.",
                code="RESIDENT_CPF_ALREADY_EXISTS",
            )

        cpf_encrypted = lgpd.encrypt_cpf(normalized_cpf)
        cpf_masked = lgpd.mask_cpf(normalized_cpf)

        resident = Resident(
            cpf_hash=cpf_hash,
            cpf_encrypted=cpf_encrypted,
            full_name=payload.full_name,
            status=ResidentStatus.PENDING_APPROVAL,
            sanction_status=SanctionStatus.NONE,
            residence_proof_issued_at=payload.residence_proof_issued_at,
        )

        try:
            self._repo.create(resident)
            self._audit.record(
                actor_type=AuditActorType.RESIDENT,
                actor_id=str(resident.id),
                action="RESIDENT_REGISTERED",
                entity_type="resident",
                entity_id=resident.id,
                details={
                    "status": resident.status.value,
                    "residence_proof_issued_at": resident.residence_proof_issued_at.isoformat(),
                },
                ip_address=ip_address,
            )
            self._db.commit()
        except IntegrityError as exc:
            self._db.rollback()
            raise ConflictError(
                "A resident with this CPF is already registered.",
                code="RESIDENT_CPF_ALREADY_EXISTS",
            ) from exc

        self._db.refresh(resident)
        return self._to_response(resident, cpf_masked=cpf_masked)

    def approve_resident(
        self,
        resident_id: uuid.UUID,
        *,
        actor: AuthenticatedUser,
        notes: str | None = None,
        ip_address: str | None = None,
    ) -> ResidentResponse:
        resident = self._repo.get_by_id(resident_id)
        if resident is None:
            raise NotFoundError(
                f"Resident '{resident_id}' was not found.",
                code="RESIDENT_NOT_FOUND",
            )

        if resident.status != ResidentStatus.PENDING_APPROVAL:
            raise ConflictError(
                f"Resident '{resident_id}' cannot be approved from status '{resident.status.value}'.",
                code="INVALID_RESIDENT_STATUS_TRANSITION",
            )

        previous_status = resident.status
        resident.status = ResidentStatus.ACTIVE
        self._repo.save(resident)

        self._audit.record(
            actor_type=actor.audit_actor_type,
            actor_id=actor.subject,
            action="RESIDENT_APPROVED",
            entity_type="resident",
            entity_id=resident.id,
            details={
                "previous_status": previous_status.value,
                "new_status": resident.status.value,
                "actor_role": actor.role.value,
                "notes": notes,
            },
            ip_address=ip_address,
        )
        self._db.commit()
        self._db.refresh(resident)
        return self._to_response(resident)

    def sanction_resident(
        self,
        resident_id: uuid.UUID,
        payload: ResidentSanctionRequest,
        *,
        actor: AuthenticatedUser,
        ip_address: str | None = None,
    ) -> ResidentResponse:
        if payload.sanction_status not in _APPLICABLE_SANCTIONS:
            raise DomainValidationError(
                "sanction_status must be one of: WARNING, SUSPENDED, PERMANENTLY_BANNED.",
                code="INVALID_SANCTION_STATUS",
            )

        resident = self._repo.get_by_id(resident_id)
        if resident is None:
            raise NotFoundError(
                f"Resident '{resident_id}' was not found.",
                code="RESIDENT_NOT_FOUND",
            )

        previous_status = resident.status
        previous_sanction = resident.sanction_status

        resident.sanction_status = payload.sanction_status
        if payload.sanction_status in _SUSPENDING_SANCTIONS:
            resident.status = ResidentStatus.SUSPENDED

        self._repo.save(resident)
        self._audit.record(
            actor_type=actor.audit_actor_type,
            actor_id=actor.subject,
            action="RESIDENT_SANCTIONED",
            entity_type="resident",
            entity_id=resident.id,
            details={
                "previous_sanction_status": previous_sanction.value,
                "new_sanction_status": resident.sanction_status.value,
                "previous_status": previous_status.value,
                "new_status": resident.status.value,
                "actor_role": actor.role.value,
                "reason": payload.reason,
            },
            ip_address=ip_address,
        )
        self._db.commit()
        self._db.refresh(resident)
        return self._to_response(resident)
