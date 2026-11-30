from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser, UserRole, resolve_actor_resident_id
from app.core.crypto import (
    export_public_key_pem,
    generate_resident_token_hash,
    get_municipal_public_key_pem,
    load_public_key,
    sign_lease_certificate,
)
from app.core.exceptions import (
    AuthorizationError,
    ConflictError,
    DomainValidationError,
    NotFoundError,
)
from app.models.card import Card
from app.models.enums import (
    AuditActorType,
    CardStatus,
    CardType,
    ResidentStatus,
    SanctionStatus,
)
from app.models.resident import Resident
from app.repositories.card_repository import CardRepository
from app.repositories.resident_repository import ResidentRepository
from app.schemas.card import (
    CardLeaseResponse,
    CardResponse,
    DigitalCardProvisionRequest,
    LeaseCertificatePayload,
    PhysicalCardCreate,
)
from app.services.audit_log_service import AuditLogService

LEASE_VALIDITY_DAYS = 30
INACTIVITY_LOCK_DAYS = 60
_CARD_ID_GENERATION_ATTEMPTS = 12
_BLOCKING_SANCTIONS = frozenset(
    {
        SanctionStatus.SUSPENDED,
        SanctionStatus.PERMANENTLY_BANNED,
    }
)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class CardService:
    """Domain service for physical/digital card issuance, Device Binding, Lease, and 60-day inactivity."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._card_repo = CardRepository(db)
        self._resident_repo = ResidentRepository(db)
        self._audit = AuditLogService(db)

    @staticmethod
    def is_inactive_over_60_days(
        resident: Resident,
        *,
        now: datetime | None = None,
    ) -> bool:
        """Return True if resident.last_benefit_used_at exists and is more than 60 days in the past."""
        if resident.last_benefit_used_at is None:
            return False
        reference = _ensure_utc(now or datetime.now(timezone.utc))
        last_used = _ensure_utc(resident.last_benefit_used_at)
        return (reference - last_used) > timedelta(days=INACTIVITY_LOCK_DAYS)

    def enforce_inactivity_lock_if_needed(
        self,
        resident: Resident,
        card: Card,
        *,
        now: datetime | None = None,
        actor_type: AuditActorType = AuditActorType.SYSTEM,
        actor_id: str | None = "inactivity-policy",
        ip_address: str | None = None,
    ) -> bool:
        """Transition an ACTIVE card to INACTIVE_LOCKED when resident inactivity exceeds 60 days.

        Returns True if the 60-day inactivity rule was triggered (caller must deny use).
        """
        if not self.is_inactive_over_60_days(resident, now=now):
            return False

        if card.status == CardStatus.ACTIVE:
            card.status = CardStatus.INACTIVE_LOCKED
            self._card_repo.save(card)
            self._audit.record(
                actor_type=actor_type,
                actor_id=actor_id,
                action="CARD_LOCKED_INACTIVITY",
                entity_type="card",
                entity_id=card.id,
                details={
                    "resident_id": str(resident.id),
                    "card_public_id": card.card_public_id,
                    "card_type": card.card_type.value,
                    "last_benefit_used_at": resident.last_benefit_used_at.isoformat()
                    if resident.last_benefit_used_at
                    else None,
                    "inactivity_limit_days": INACTIVITY_LOCK_DAYS,
                },
                ip_address=ip_address,
            )

        return True

    def _generate_unique_card_public_id(self) -> str:
        for _ in range(_CARD_ID_GENERATION_ATTEMPTS):
            candidate = f"MAC-{secrets.token_hex(3).upper()}"
            if self._card_repo.get_by_public_id(candidate) is None:
                return candidate
        raise ConflictError(
            "Unable to allocate a unique card_public_id. Please retry.",
            code="CARD_PUBLIC_ID_ALLOCATION_FAILED",
        )

    @staticmethod
    def _assert_resident_eligible_for_card(resident: Resident) -> None:
        if resident.sanction_status in _BLOCKING_SANCTIONS:
            raise ConflictError(
                f"Resident '{resident.id}' has blocking sanction '{resident.sanction_status.value}'.",
                code="RESIDENT_SANCTIONED",
            )
        if resident.status != ResidentStatus.ACTIVE:
            raise ConflictError(
                f"Resident '{resident.id}' must be ACTIVE (current status: '{resident.status.value}').",
                code="RESIDENT_NOT_ACTIVE",
            )

    @staticmethod
    def _assert_card_ownership_if_resident(
        card: Card,
        actor: AuthenticatedUser,
    ) -> None:
        if actor.role == UserRole.RESIDENT:
            actor_resident_id = resolve_actor_resident_id(actor)
            if card.resident_id != actor_resident_id:
                raise AuthorizationError(
                    "Residents can only manage their own cards.",
                    code="CARD_OWNERSHIP_REQUIRED",
                )

    @staticmethod
    def _build_lease_response(
        card: Card,
        *,
        revoked_previous_card_ids: list[uuid.UUID] | None = None,
    ) -> CardLeaseResponse:
        if not card.public_key_pem or card.lease_expires_at is None:
            raise DomainValidationError(
                "Digital card is missing public_key_pem or lease_expires_at.",
                code="INVALID_DIGITAL_CARD_STATE",
            )

        lease_expires_utc = _ensure_utc(card.lease_expires_at)
        resident_token_hash = generate_resident_token_hash(card.resident_id)
        lease_claims = {
            "card_public_id": card.card_public_id,
            "resident_token_hash": resident_token_hash,
            "user_public_key_pem": card.public_key_pem,
            "lease_expires_at": lease_expires_utc.isoformat(),
        }
        lease_certificate = sign_lease_certificate(
            lease_claims,
            expires_at=lease_expires_utc,
        )
        base = CardResponse.model_validate(card)
        return CardLeaseResponse(
            **base.model_dump(),
            lease_certificate=lease_certificate,
            lease_payload=LeaseCertificatePayload(
                card_public_id=card.card_public_id,
                resident_token_hash=resident_token_hash,
                user_public_key_pem=card.public_key_pem,
                lease_expires_at=lease_expires_utc,
            ),
            municipal_public_key_pem=get_municipal_public_key_pem(),
            revoked_previous_card_ids=revoked_previous_card_ids or [],
        )

    def issue_physical_card(
        self,
        payload: PhysicalCardCreate,
        *,
        actor: AuthenticatedUser,
        ip_address: str | None = None,
    ) -> CardResponse:
        resident = self._resident_repo.get_by_id(payload.resident_id)
        if resident is None:
            raise NotFoundError(
                f"Resident '{payload.resident_id}' was not found.",
                code="RESIDENT_NOT_FOUND",
            )

        self._assert_resident_eligible_for_card(resident)

        if payload.card_public_id is not None:
            if self._card_repo.get_by_public_id(payload.card_public_id) is not None:
                raise ConflictError(
                    f"Card with card_public_id '{payload.card_public_id}' already exists.",
                    code="CARD_PUBLIC_ID_ALREADY_EXISTS",
                )
            card_public_id = payload.card_public_id
        else:
            card_public_id = self._generate_unique_card_public_id()

        card = Card(
            resident_id=resident.id,
            card_public_id=card_public_id,
            card_type=CardType.PHYSICAL,
            status=CardStatus.ACTIVE,
        )

        try:
            self._card_repo.create(card)
            self._audit.record(
                actor_type=actor.audit_actor_type,
                actor_id=actor.subject,
                action="PHYSICAL_CARD_ISSUED",
                entity_type="card",
                entity_id=card.id,
                details={
                    "resident_id": str(resident.id),
                    "card_public_id": card.card_public_id,
                    "card_type": card.card_type.value,
                    "actor_role": actor.role.value,
                },
                ip_address=ip_address,
            )
            self._db.commit()
        except IntegrityError as exc:
            self._db.rollback()
            raise ConflictError(
                f"Card with card_public_id '{card_public_id}' already exists.",
                code="CARD_PUBLIC_ID_ALREADY_EXISTS",
            ) from exc

        self._db.refresh(card)
        return CardResponse.model_validate(card)

    def provision_digital_card(
        self,
        payload: DigitalCardProvisionRequest,
        *,
        actor: AuthenticatedUser,
        ip_address: str | None = None,
    ) -> CardLeaseResponse:
        if actor.role == UserRole.RESIDENT:
            actor_resident_id = resolve_actor_resident_id(actor)
            if (
                payload.resident_id is not None
                and payload.resident_id != actor_resident_id
            ):
                raise AuthorizationError(
                    "Residents can only provision a digital card for themselves.",
                    code="CARD_OWNERSHIP_REQUIRED",
                )
            target_resident_id = actor_resident_id
        else:
            if payload.resident_id is None:
                raise DomainValidationError(
                    "resident_id is required when provisioning a digital card as ADMIN.",
                    code="RESIDENT_ID_REQUIRED",
                )
            target_resident_id = payload.resident_id

        try:
            parsed_public_key = load_public_key(payload.public_key_pem)
            normalized_public_key_pem = export_public_key_pem(parsed_public_key)
        except ValueError as exc:
            raise DomainValidationError(
                f"Invalid ECDSA P-256 public_key_pem: {exc}",
                code="INVALID_PUBLIC_KEY_PEM",
            ) from exc

        resident = self._resident_repo.get_by_id(target_resident_id)
        if resident is None:
            raise NotFoundError(
                f"Resident '{target_resident_id}' was not found.",
                code="RESIDENT_NOT_FOUND",
            )

        self._assert_resident_eligible_for_card(resident)

        now = datetime.now(timezone.utc)
        if self.is_inactive_over_60_days(resident, now=now):
            for active_card in self._card_repo.list_active_by_resident(resident.id):
                self.enforce_inactivity_lock_if_needed(
                    resident,
                    active_card,
                    now=now,
                    actor_type=actor.audit_actor_type,
                    actor_id=actor.subject,
                    ip_address=ip_address,
                )
            self._db.commit()
            raise ConflictError(
                "Resident benefit has been inactive for more than 60 days; assisted reactivation is required.",
                code="CARD_INACTIVE_60_DAYS",
            )

        # Device Binding (atomic): revoke all prior DIGITAL cards without touching PHYSICAL cards.
        previous_digital_cards = self._card_repo.list_non_revoked_digital_by_resident(
            resident.id
        )
        revoked_ids: list[uuid.UUID] = []
        for previous_card in previous_digital_cards:
            previous_card.status = CardStatus.REVOKED
            previous_card.revoked_at = now
            self._card_repo.save(previous_card)
            revoked_ids.append(previous_card.id)

        card_public_id = self._generate_unique_card_public_id()
        lease_expires_at = now + timedelta(days=LEASE_VALIDITY_DAYS)

        new_card = Card(
            resident_id=resident.id,
            card_public_id=card_public_id,
            card_type=CardType.DIGITAL,
            public_key_pem=normalized_public_key_pem,
            device_model=payload.device_model,
            lease_expires_at=lease_expires_at,
            status=CardStatus.ACTIVE,
        )

        try:
            self._card_repo.create(new_card)
            self._audit.record(
                actor_type=actor.audit_actor_type,
                actor_id=actor.subject,
                action="DIGITAL_CARD_PROVISIONED",
                entity_type="card",
                entity_id=new_card.id,
                details={
                    "resident_id": str(resident.id),
                    "card_public_id": new_card.card_public_id,
                    "device_model": new_card.device_model,
                    "lease_expires_at": lease_expires_at.isoformat(),
                    "revoked_previous_card_ids": [str(cid) for cid in revoked_ids],
                    "actor_role": actor.role.value,
                },
                ip_address=ip_address,
            )
            self._db.commit()
        except IntegrityError as exc:
            self._db.rollback()
            raise ConflictError(
                "Failed to provision digital card due to a concurrent Device Binding conflict.",
                code="DIGITAL_CARD_PROVISION_CONFLICT",
            ) from exc

        self._db.refresh(new_card)
        return self._build_lease_response(
            new_card,
            revoked_previous_card_ids=revoked_ids,
        )

    def renew_lease(
        self,
        card_id: uuid.UUID,
        *,
        actor: AuthenticatedUser,
        ip_address: str | None = None,
    ) -> CardLeaseResponse:
        card = self._card_repo.get_by_id(card_id)
        if card is None:
            raise NotFoundError(
                f"Card '{card_id}' was not found.",
                code="CARD_NOT_FOUND",
            )

        self._assert_card_ownership_if_resident(card, actor)

        if card.card_type != CardType.DIGITAL or not card.public_key_pem:
            raise DomainValidationError(
                "Lease renewal is only supported for DIGITAL cards with an ECDSA P-256 public key.",
                code="INVALID_CARD_TYPE_FOR_LEASE",
            )

        resident = self._resident_repo.get_by_id(card.resident_id)
        if resident is None:
            raise NotFoundError(
                f"Resident '{card.resident_id}' was not found.",
                code="RESIDENT_NOT_FOUND",
            )

        self._assert_resident_eligible_for_card(resident)

        if card.status == CardStatus.REVOKED:
            raise ConflictError(
                f"Card '{card.card_public_id}' is REVOKED and cannot renew its lease.",
                code="CARD_REVOKED",
            )

        if card.status == CardStatus.INACTIVE_LOCKED:
            raise ConflictError(
                f"Card '{card.card_public_id}' is locked due to 60-day inactivity.",
                code="CARD_INACTIVE_60_DAYS",
            )

        now = datetime.now(timezone.utc)
        if self.enforce_inactivity_lock_if_needed(
            resident,
            card,
            now=now,
            actor_type=actor.audit_actor_type,
            actor_id=actor.subject,
            ip_address=ip_address,
        ):
            self._db.commit()
            raise ConflictError(
                f"Card '{card.card_public_id}' was locked due to more than 60 days of inactivity.",
                code="CARD_INACTIVE_60_DAYS",
            )

        new_lease_expires_at = now + timedelta(days=LEASE_VALIDITY_DAYS)
        card.lease_expires_at = new_lease_expires_at
        self._card_repo.save(card)

        self._audit.record(
            actor_type=actor.audit_actor_type,
            actor_id=actor.subject,
            action="CARD_LEASE_RENEWED",
            entity_type="card",
            entity_id=card.id,
            details={
                "resident_id": str(resident.id),
                "card_public_id": card.card_public_id,
                "lease_expires_at": new_lease_expires_at.isoformat(),
                "actor_role": actor.role.value,
            },
            ip_address=ip_address,
        )
        self._db.commit()
        self._db.refresh(card)
        return self._build_lease_response(card)

    def revoke_card(
        self,
        card_id: uuid.UUID,
        *,
        actor: AuthenticatedUser,
        reason: str | None = None,
        ip_address: str | None = None,
    ) -> CardResponse:
        card = self._card_repo.get_by_id(card_id)
        if card is None:
            raise NotFoundError(
                f"Card '{card_id}' was not found.",
                code="CARD_NOT_FOUND",
            )

        self._assert_card_ownership_if_resident(card, actor)

        if card.status == CardStatus.REVOKED:
            raise ConflictError(
                f"Card '{card.card_public_id}' is already REVOKED.",
                code="CARD_ALREADY_REVOKED",
            )

        previous_status = card.status
        now = datetime.now(timezone.utc)
        card.status = CardStatus.REVOKED
        card.revoked_at = now
        self._card_repo.save(card)

        self._audit.record(
            actor_type=actor.audit_actor_type,
            actor_id=actor.subject,
            action="CARD_REVOKED",
            entity_type="card",
            entity_id=card.id,
            details={
                "resident_id": str(card.resident_id),
                "card_public_id": card.card_public_id,
                "card_type": card.card_type.value,
                "previous_status": previous_status.value,
                "revoked_at": now.isoformat(),
                "reason": reason,
                "actor_role": actor.role.value,
            },
            ip_address=ip_address,
        )
        self._db.commit()
        self._db.refresh(card)
        return CardResponse.model_validate(card)
