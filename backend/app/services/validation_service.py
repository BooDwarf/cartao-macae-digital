from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedUser, UserRole, resolve_actor_resident_id
from app.core.config import settings
from app.core.crypto import (
    export_public_key_pem,
    generate_resident_token_hash,
    load_public_key,
    verify_lease_certificate,
    verify_message_signature,
)
from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError
from app.models.card import Card
from app.models.enums import (
    AuditActorType,
    CardStatus,
    CardType,
    ResidentStatus,
    SanctionStatus,
    SyncStatus,
    ValidationState,
)
from app.models.validation import Validation
from app.models.validator import Validator
from app.repositories.bus_line_repository import BusLineRepository
from app.repositories.card_repository import CardRepository
from app.repositories.resident_repository import ResidentRepository
from app.repositories.validation_repository import ValidationRepository
from app.schemas.validation import (
    OfflineSyncItemResult,
    OfflineSyncRequest,
    OfflineSyncResponse,
    ValidationResponse,
    ValidationTapRequest,
    ValidationTapResponse,
)
from app.services.audit_log_service import AuditLogService
from app.services.card_service import CardService

ANTI_PASSBACK_WINDOW_MINUTES = 15
DRIVER_RELEASE_TIMEOUT_SECONDS = 60
AWAITING_RELEASE_DISPLAY_MESSAGE = "MACAE CIDADAO - AGUARDANDO LIBERACAO"

_BLOCKING_SANCTIONS = frozenset(
    {
        SanctionStatus.SUSPENDED,
        SanctionStatus.PERMANENTLY_BANNED,
    }
)

_DENIAL_DISPLAY_MESSAGES: dict[str, str] = {
    "ANTI_PASSBACK_ACTIVE": "BENEFICIO JA UTILIZADO NESTA LINHA (15 MIN)",
    "BUS_LINE_INACTIVE": "LINHA INATIVA",
    "CARD_INACTIVE_60_DAYS": "CARTAO BLOQUEADO POR INATIVIDADE (60 DIAS)",
    "CARD_REVOKED": "CARTAO REVOGADO",
    "INVALID_DEVICE_SIGNATURE": "ASSINATURA DO DISPOSITIVO INVALIDA",
    "INVALID_LEASE_CERTIFICATE": "CERTIFICADO DE LEASE INVALIDO",
    "LEASE_CARD_MISMATCH": "CERTIFICADO NAO CORRESPONDE AO CARTAO",
    "LEASE_EXPIRED": "CERTIFICADO DE LEASE EXPIRADO",
    "LEASE_KEY_MISMATCH": "CHAVE DO CERTIFICADO DIVERGENTE",
    "LEASE_RESIDENT_MISMATCH": "CERTIFICADO NAO CORRESPONDE AO MORADOR",
    "MISSING_CARD_PUBLIC_KEY": "CARTAO DIGITAL SEM CHAVE PUBLICA",
    "MISSING_DIGITAL_CREDENTIALS": "CREDENCIAL DIGITAL INCOMPLETA",
    "RESIDENT_NOT_ACTIVE": "CADASTRO INATIVO",
    "RESIDENT_PERMANENTLY_BANNED": "BENEFICIO BANIDO DEFINITIVAMENTE",
    "RESIDENT_SUSPENDED": "BENEFICIO SUSPENSO",
}


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class TapOutcome:
    """Service result carrying both the response body and HTTP status code for /validations/tap."""

    response: ValidationTapResponse
    status_code: int


class ValidationService:
    """Domain service for tap validation, driver release state machine, and offline Store-and-Forward sync."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._validation_repo = ValidationRepository(db)
        self._card_repo = CardRepository(db)
        self._resident_repo = ResidentRepository(db)
        self._bus_line_repo = BusLineRepository(db)
        self._card_service = CardService(db)
        self._audit = AuditLogService(db)

    @staticmethod
    def _canonical_tap_message(card_public_id: str, challenge_nonce: str) -> str:
        return f"{card_public_id}:{challenge_nonce}"

    @staticmethod
    def _verify_digital_credentials(
        card: Card,
        *,
        challenge_nonce: str,
        lease_certificate: str | None,
        device_signature: str | None,
        reference_time: datetime,
        verify_exp_against_now: bool,
    ) -> str | None:
        """Zero-Trust verification of municipal ES256 Lease certificate and device ECDSA P-256 signature.

        Returns None when valid, or an explicit denial_reason string on failure.
        """
        if not lease_certificate or not device_signature:
            return "MISSING_DIGITAL_CREDENTIALS"

        if not card.public_key_pem:
            return "MISSING_CARD_PUBLIC_KEY"

        try:
            claims = verify_lease_certificate(
                lease_certificate,
                verify_exp=verify_exp_against_now,
            )
        except ValueError as exc:
            if "expired" in str(exc).lower():
                return "LEASE_EXPIRED"
            return "INVALID_LEASE_CERTIFICATE"

        if not verify_exp_against_now:
            exp_claim = claims.get("exp")
            if exp_claim is None:
                return "INVALID_LEASE_CERTIFICATE"
            try:
                exp_ts = float(exp_claim)
            except (TypeError, ValueError):
                return "INVALID_LEASE_CERTIFICATE"
            if reference_time.timestamp() > exp_ts:
                return "LEASE_EXPIRED"

        if claims.get("card_public_id") != card.card_public_id:
            return "LEASE_CARD_MISMATCH"

        expected_token_hash = generate_resident_token_hash(card.resident_id)
        if claims.get("resident_token_hash") != expected_token_hash:
            return "LEASE_RESIDENT_MISMATCH"

        lease_user_pem = claims.get("user_public_key_pem")
        if lease_user_pem is not None:
            try:
                normalized_lease_key = export_public_key_pem(
                    load_public_key(str(lease_user_pem))
                )
                normalized_card_key = export_public_key_pem(
                    load_public_key(card.public_key_pem)
                )
            except ValueError:
                return "LEASE_KEY_MISMATCH"
            if normalized_lease_key != normalized_card_key:
                return "LEASE_KEY_MISMATCH"

        canonical_message = ValidationService._canonical_tap_message(
            card.card_public_id,
            challenge_nonce,
        )
        if not verify_message_signature(
            canonical_message,
            device_signature,
            card.public_key_pem,
        ):
            return "INVALID_DEVICE_SIGNATURE"

        return None

    def _build_idempotent_tap_response(
        self,
        existing: Validation,
        *,
        now: datetime,
    ) -> ValidationTapResponse:
        resident = self._resident_repo.get_by_id(existing.resident_id)
        resident_name = resident.full_name if resident is not None else None

        if existing.state == ValidationState.AWAITING_DRIVER_RELEASE:
            elapsed = int((now - _ensure_utc(existing.tapped_at)).total_seconds())
            remaining = max(0, DRIVER_RELEASE_TIMEOUT_SECONDS - elapsed)
            return ValidationTapResponse(
                validation_id=existing.id,
                state=existing.state,
                display_message=AWAITING_RELEASE_DISPLAY_MESSAGE,
                denial_reason=None,
                passenger_fare_brl=settings.social_fare_brl,
                full_fare_snapshot_brl=existing.full_fare_snapshot_brl,
                resident_name=resident_name,
                expires_in_seconds=remaining,
                idempotency_replayed=True,
                tapped_at=existing.tapped_at,
            )

        if existing.state == ValidationState.DENIED:
            display_msg = _DENIAL_DISPLAY_MESSAGES.get(
                existing.denial_reason or "",
                "ACESSO NEGADO",
            )
            return ValidationTapResponse(
                validation_id=existing.id,
                state=existing.state,
                display_message=display_msg,
                denial_reason=existing.denial_reason,
                passenger_fare_brl=None,
                full_fare_snapshot_brl=existing.full_fare_snapshot_brl,
                resident_name=resident_name,
                expires_in_seconds=None,
                idempotency_replayed=True,
                tapped_at=existing.tapped_at,
            )

        state_messages = {
            ValidationState.COMPLETED: "EMBARQUE CONCLUIDO",
            ValidationState.CANCELLED_BY_DRIVER: "EMBARQUE CANCELADO PELO MOTORISTA",
            ValidationState.EXPIRED: "TEMPO DE LIBERACAO EXPIRADO",
        }
        return ValidationTapResponse(
            validation_id=existing.id,
            state=existing.state,
            display_message=state_messages.get(existing.state, existing.state.value),
            denial_reason=existing.denial_reason,
            passenger_fare_brl=(
                existing.passenger_paid_brl
                if existing.state == ValidationState.COMPLETED
                else None
            ),
            full_fare_snapshot_brl=existing.full_fare_snapshot_brl,
            resident_name=resident_name,
            expires_in_seconds=None,
            idempotency_replayed=True,
            tapped_at=existing.tapped_at,
        )

    def _record_denied_tap(
        self,
        *,
        resident_id: uuid.UUID,
        resident_name: str,
        card_id: uuid.UUID,
        bus_line_id: uuid.UUID,
        full_fare_brl: Decimal,
        validator_id: uuid.UUID,
        idempotency_key: uuid.UUID,
        challenge_nonce: str,
        denial_reason: str,
        tapped_at: datetime,
        http_status: int,
    ) -> TapOutcome:
        validation = Validation(
            resident_id=resident_id,
            card_id=card_id,
            bus_line_id=bus_line_id,
            validator_id=validator_id,
            idempotency_key=idempotency_key,
            challenge_nonce=challenge_nonce,
            state=ValidationState.DENIED,
            denial_reason=denial_reason,
            full_fare_snapshot_brl=full_fare_brl,
            passenger_paid_brl=Decimal("0.00"),
            municipal_subsidy_brl=Decimal("0.00"),
            sync_status=SyncStatus.ONLINE,
            fraud_flag=False,
            tapped_at=tapped_at,
            completed_at=None,
        )
        try:
            self._validation_repo.create(validation)
            self._db.commit()
        except IntegrityError as exc:
            self._db.rollback()
            existing = self._validation_repo.get_by_idempotency_key(idempotency_key)
            if existing is not None:
                return TapOutcome(
                    response=self._build_idempotent_tap_response(
                        existing,
                        now=tapped_at,
                    ),
                    status_code=200,
                )
            raise ConflictError(
                "Challenge nonce has already been used for this card.",
                code="REPLAY_DETECTED",
            ) from exc

        self._db.refresh(validation)
        return TapOutcome(
            response=ValidationTapResponse(
                validation_id=validation.id,
                state=ValidationState.DENIED,
                display_message=_DENIAL_DISPLAY_MESSAGES.get(
                    denial_reason,
                    "ACESSO NEGADO",
                ),
                denial_reason=denial_reason,
                passenger_fare_brl=None,
                full_fare_snapshot_brl=validation.full_fare_snapshot_brl,
                resident_name=resident_name,
                expires_in_seconds=None,
                idempotency_replayed=False,
                tapped_at=validation.tapped_at,
            ),
            status_code=http_status,
        )

    def tap(
        self,
        payload: ValidationTapRequest,
        *,
        validator: Validator,
        ip_address: str | None = None,
    ) -> TapOutcome:
        now = datetime.now(timezone.utc)

        # 1. Idempotency FIRST: network retries return the stored validation (HTTP 200) without duplication.
        existing = self._validation_repo.get_by_idempotency_key(payload.idempotency_key)
        if existing is not None:
            return TapOutcome(
                response=self._build_idempotent_tap_response(existing, now=now),
                status_code=200,
            )

        # 2. Lookup card and bus line.
        card = self._card_repo.get_by_public_id(payload.card_public_id)
        if card is None:
            raise NotFoundError(
                f"Card '{payload.card_public_id}' was not found.",
                code="CARD_NOT_FOUND",
            )

        bus_line = self._bus_line_repo.get_by_code(payload.bus_line_code)
        if bus_line is None:
            raise NotFoundError(
                f"Bus line '{payload.bus_line_code}' was not found.",
                code="BUS_LINE_NOT_FOUND",
            )

        # 3. Anti-replay: reject reused (card_id, challenge_nonce) with HTTP 409 REPLAY_DETECTED.
        if (
            self._validation_repo.get_by_card_and_nonce(
                card.id,
                payload.challenge_nonce,
            )
            is not None
        ):
            raise ConflictError(
                f"Replay attack detected: challenge_nonce already used for card '{card.card_public_id}'.",
                code="REPLAY_DETECTED",
            )

        resident = self._resident_repo.get_by_id(card.resident_id)
        if resident is None:
            raise NotFoundError(
                f"Resident '{card.resident_id}' was not found.",
                code="RESIDENT_NOT_FOUND",
            )

        def deny(reason: str, http_status: int = 403) -> TapOutcome:
            return self._record_denied_tap(
                resident_id=resident.id,
                resident_name=resident.full_name,
                card_id=card.id,
                bus_line_id=bus_line.id,
                full_fare_brl=bus_line.full_fare_brl,
                validator_id=validator.id,
                idempotency_key=payload.idempotency_key,
                challenge_nonce=payload.challenge_nonce,
                denial_reason=reason,
                tapped_at=now,
                http_status=http_status,
            )

        # 4. Bus line active check.
        if not bus_line.is_active:
            return deny("BUS_LINE_INACTIVE", http_status=403)

        # 5. Zero-Trust ECDSA P-256 verification for DIGITAL cards.
        if card.card_type == CardType.DIGITAL:
            crypto_failure = self._verify_digital_credentials(
                card,
                challenge_nonce=payload.challenge_nonce,
                lease_certificate=payload.lease_certificate,
                device_signature=payload.device_signature,
                reference_time=now,
                verify_exp_against_now=True,
            )
            if crypto_failure is not None:
                return deny(crypto_failure, http_status=403)

        # 6. Resident status and sanctions check.
        if resident.sanction_status == SanctionStatus.PERMANENTLY_BANNED:
            return deny("RESIDENT_PERMANENTLY_BANNED", http_status=403)
        if resident.sanction_status == SanctionStatus.SUSPENDED:
            return deny("RESIDENT_SUSPENDED", http_status=403)
        if resident.status != ResidentStatus.ACTIVE:
            return deny("RESIDENT_NOT_ACTIVE", http_status=403)

        # 7. Card status, 60-day inactivity lock, and DB lease expiration.
        if card.status == CardStatus.REVOKED:
            return deny("CARD_REVOKED", http_status=403)
        if card.status == CardStatus.INACTIVE_LOCKED:
            return deny("CARD_INACTIVE_60_DAYS", http_status=403)

        if self._card_service.enforce_inactivity_lock_if_needed(
            resident,
            card,
            now=now,
            actor_type=AuditActorType.VALIDATOR,
            actor_id=validator.device_code,
            ip_address=ip_address,
        ):
            return deny("CARD_INACTIVE_60_DAYS", http_status=403)

        if card.card_type == CardType.DIGITAL and (
            card.lease_expires_at is None or now > _ensure_utc(card.lease_expires_at)
        ):
            return deny("LEASE_EXPIRED", http_status=403)

        # 8. Unified Anti-Passback (15 min) across physical + digital cards by (resident_id, bus_line_id).
        antipassback_since = now - timedelta(minutes=ANTI_PASSBACK_WINDOW_MINUTES)
        recent_boarding = self._validation_repo.find_recent_antipassback(
            resident_id=resident.id,
            bus_line_id=bus_line.id,
            since=antipassback_since,
        )
        if recent_boarding is not None:
            return deny("ANTI_PASSBACK_ACTIVE", http_status=409)

        # 9. Approved -> enter AWAITING_DRIVER_RELEASE with 60s window.
        validation = Validation(
            resident_id=resident.id,
            card_id=card.id,
            bus_line_id=bus_line.id,
            validator_id=validator.id,
            idempotency_key=payload.idempotency_key,
            challenge_nonce=payload.challenge_nonce,
            state=ValidationState.AWAITING_DRIVER_RELEASE,
            denial_reason=None,
            full_fare_snapshot_brl=bus_line.full_fare_brl,
            passenger_paid_brl=Decimal("0.00"),
            municipal_subsidy_brl=Decimal("0.00"),
            sync_status=SyncStatus.ONLINE,
            fraud_flag=False,
            tapped_at=now,
            completed_at=None,
        )

        try:
            self._validation_repo.create(validation)
            self._db.commit()
        except IntegrityError as exc:
            self._db.rollback()
            raced = self._validation_repo.get_by_idempotency_key(
                payload.idempotency_key
            )
            if raced is not None:
                return TapOutcome(
                    response=self._build_idempotent_tap_response(raced, now=now),
                    status_code=200,
                )
            raise ConflictError(
                f"Replay attack detected: challenge_nonce already used for card '{card.card_public_id}'.",
                code="REPLAY_DETECTED",
            ) from exc

        self._db.refresh(validation)
        return TapOutcome(
            response=ValidationTapResponse(
                validation_id=validation.id,
                state=ValidationState.AWAITING_DRIVER_RELEASE,
                display_message=AWAITING_RELEASE_DISPLAY_MESSAGE,
                denial_reason=None,
                passenger_fare_brl=settings.social_fare_brl,
                full_fare_snapshot_brl=validation.full_fare_snapshot_brl,
                resident_name=resident.full_name,
                expires_in_seconds=DRIVER_RELEASE_TIMEOUT_SECONDS,
                idempotency_replayed=False,
                tapped_at=validation.tapped_at,
            ),
            status_code=200,
        )

    def confirm_release(
        self,
        validation_id: uuid.UUID,
        *,
        validator: Validator,
    ) -> ValidationResponse:
        validation = self._validation_repo.get_by_id(validation_id)
        if validation is None:
            raise NotFoundError(
                f"Validation '{validation_id}' was not found.",
                code="VALIDATION_NOT_FOUND",
            )

        if validation.validator_id != validator.id:
            raise AuthorizationError(
                "Only the validator that initiated this validation can confirm driver release.",
                code="VALIDATOR_MISMATCH",
            )

        if validation.state != ValidationState.AWAITING_DRIVER_RELEASE:
            raise ConflictError(
                f"Validation '{validation_id}' cannot be confirmed from state '{validation.state.value}'.",
                code="INVALID_VALIDATION_STATE",
            )

        now = datetime.now(timezone.utc)
        elapsed = now - _ensure_utc(validation.tapped_at)
        if elapsed > timedelta(seconds=DRIVER_RELEASE_TIMEOUT_SECONDS):
            validation.state = ValidationState.EXPIRED
            self._validation_repo.save(validation)
            self._db.commit()
            raise ConflictError(
                f"Validation '{validation_id}' expired after {DRIVER_RELEASE_TIMEOUT_SECONDS} seconds without driver confirmation.",
                code="VALIDATION_EXPIRED",
            )

        social_fare = settings.social_fare_brl
        subsidy = max(Decimal("0.00"), validation.full_fare_snapshot_brl - social_fare)

        validation.state = ValidationState.COMPLETED
        validation.passenger_paid_brl = social_fare
        validation.municipal_subsidy_brl = subsidy
        validation.completed_at = now
        self._validation_repo.save(validation)

        card = self._card_repo.get_by_id(validation.card_id)
        if card is not None:
            card.last_used_at = now
            self._card_repo.save(card)

        resident = self._resident_repo.get_by_id(validation.resident_id)
        if resident is not None:
            resident.last_benefit_used_at = now
            self._resident_repo.save(resident)

        self._db.commit()
        self._db.refresh(validation)
        return ValidationResponse.model_validate(validation)

    def cancel_validation(
        self,
        validation_id: uuid.UUID,
        *,
        validator: Validator,
    ) -> ValidationResponse:
        validation = self._validation_repo.get_by_id(validation_id)
        if validation is None:
            raise NotFoundError(
                f"Validation '{validation_id}' was not found.",
                code="VALIDATION_NOT_FOUND",
            )

        if validation.validator_id != validator.id:
            raise AuthorizationError(
                "Only the validator that initiated this validation can cancel it.",
                code="VALIDATOR_MISMATCH",
            )

        if validation.state != ValidationState.AWAITING_DRIVER_RELEASE:
            raise ConflictError(
                f"Validation '{validation_id}' cannot be cancelled from state '{validation.state.value}'.",
                code="INVALID_VALIDATION_STATE",
            )

        validation.state = ValidationState.CANCELLED_BY_DRIVER
        self._validation_repo.save(validation)
        self._db.commit()
        self._db.refresh(validation)
        return ValidationResponse.model_validate(validation)

    def sync_offline_batch(
        self,
        payload: OfflineSyncRequest,
        *,
        validator: Validator,
        ip_address: str | None = None,
    ) -> OfflineSyncResponse:
        synced = 0
        duplicates_ignored = 0
        flagged_fraud = 0
        rejected = 0
        results: list[OfflineSyncItemResult] = []

        social_fare = settings.social_fare_brl

        for item in payload.items:
            item_tapped_at = _ensure_utc(item.tapped_at)

            # 1. Idempotency check
            existing = self._validation_repo.get_by_idempotency_key(
                item.idempotency_key
            )
            if existing is not None:
                duplicates_ignored += 1
                results.append(
                    OfflineSyncItemResult(
                        idempotency_key=item.idempotency_key,
                        outcome="DUPLICATE_IGNORED",
                        validation_id=existing.id,
                        fraud_flag=existing.fraud_flag,
                        reason="IDEMPOTENCY_KEY_ALREADY_EXISTS",
                    )
                )
                continue

            # 2. Resolve card & bus line
            card = self._card_repo.get_by_public_id(item.card_public_id)
            if card is None:
                rejected += 1
                results.append(
                    OfflineSyncItemResult(
                        idempotency_key=item.idempotency_key,
                        outcome="REJECTED",
                        reason="CARD_NOT_FOUND",
                    )
                )
                continue

            bus_line = self._bus_line_repo.get_by_code(item.bus_line_code)
            if bus_line is None:
                rejected += 1
                results.append(
                    OfflineSyncItemResult(
                        idempotency_key=item.idempotency_key,
                        outcome="REJECTED",
                        reason="BUS_LINE_NOT_FOUND",
                    )
                )
                continue

            # 3. Anti-replay check (card_id, challenge_nonce)
            if (
                self._validation_repo.get_by_card_and_nonce(
                    card.id,
                    item.challenge_nonce,
                )
                is not None
            ):
                rejected += 1
                results.append(
                    OfflineSyncItemResult(
                        idempotency_key=item.idempotency_key,
                        outcome="REJECTED",
                        reason="REPLAY_DETECTED",
                    )
                )
                continue

            # 4. Zero-Trust ECDSA P-256 verification for DIGITAL cards (lease exp checked against item tapped_at)
            if card.card_type == CardType.DIGITAL:
                crypto_failure = self._verify_digital_credentials(
                    card,
                    challenge_nonce=item.challenge_nonce,
                    lease_certificate=item.lease_certificate,
                    device_signature=item.device_signature,
                    reference_time=item_tapped_at,
                    verify_exp_against_now=False,
                )
                if crypto_failure is not None:
                    rejected += 1
                    results.append(
                        OfflineSyncItemResult(
                            idempotency_key=item.idempotency_key,
                            outcome="REJECTED",
                            reason=crypto_failure,
                        )
                    )
                    continue

            # 5. Eventual consistency fraud checks
            fraud_reasons: list[str] = []
            if card.revoked_at is not None and item_tapped_at > _ensure_utc(
                card.revoked_at
            ):
                fraud_reasons.append("USED_AFTER_REVOCATION")

            cross_validator_hit = self._validation_repo.find_recent_antipassback(
                resident_id=card.resident_id,
                bus_line_id=bus_line.id,
                since=item_tapped_at
                - timedelta(minutes=ANTI_PASSBACK_WINDOW_MINUTES),
                until=item_tapped_at
                + timedelta(minutes=ANTI_PASSBACK_WINDOW_MINUTES),
                exclude_validator_id=validator.id,
            )
            if cross_validator_hit is not None:
                fraud_reasons.append("CROSS_VALIDATOR_ANTI_PASSBACK")

            is_fraud = bool(fraud_reasons)

            # 6. Tariff snapshot & state persistence inside a per-item savepoint
            full_fare = bus_line.full_fare_brl
            if item.completed:
                state = ValidationState.COMPLETED
                passenger_paid = social_fare
                municipal_subsidy = max(Decimal("0.00"), full_fare - social_fare)
                completed_at: datetime | None = item_tapped_at
            else:
                state = ValidationState.CANCELLED_BY_DRIVER
                passenger_paid = Decimal("0.00")
                municipal_subsidy = Decimal("0.00")
                completed_at = None

            validation = Validation(
                resident_id=card.resident_id,
                card_id=card.id,
                bus_line_id=bus_line.id,
                validator_id=validator.id,
                idempotency_key=item.idempotency_key,
                challenge_nonce=item.challenge_nonce,
                state=state,
                denial_reason=None,
                full_fare_snapshot_brl=full_fare,
                passenger_paid_brl=passenger_paid,
                municipal_subsidy_brl=municipal_subsidy,
                sync_status=SyncStatus.OFFLINE_SYNCED,
                fraud_flag=is_fraud,
                tapped_at=item_tapped_at,
                completed_at=completed_at,
            )

            try:
                with self._db.begin_nested():
                    self._validation_repo.create(validation)

                    if item.completed:
                        if card.last_used_at is None or item_tapped_at > _ensure_utc(
                            card.last_used_at
                        ):
                            card.last_used_at = item_tapped_at
                            self._card_repo.save(card)

                        resident = self._resident_repo.get_by_id(card.resident_id)
                        if resident is not None and (
                            resident.last_benefit_used_at is None
                            or item_tapped_at
                            > _ensure_utc(resident.last_benefit_used_at)
                        ):
                            resident.last_benefit_used_at = item_tapped_at
                            self._resident_repo.save(resident)

                    if is_fraud:
                        self._audit.record(
                            actor_type=AuditActorType.VALIDATOR,
                            actor_id=validator.device_code,
                            action="OFFLINE_FRAUD_DETECTED",
                            entity_type="validation",
                            entity_id=validation.id,
                            details={
                                "resident_id": str(card.resident_id),
                                "card_id": str(card.id),
                                "card_public_id": card.card_public_id,
                                "bus_line_code": bus_line.code,
                                "validator_device_code": validator.device_code,
                                "tapped_at": item_tapped_at.isoformat(),
                                "fraud_reasons": fraud_reasons,
                            },
                            ip_address=ip_address,
                        )
            except IntegrityError:
                rejected += 1
                results.append(
                    OfflineSyncItemResult(
                        idempotency_key=item.idempotency_key,
                        outcome="REJECTED",
                        reason="INTEGRITY_CONFLICT",
                    )
                )
                continue

            synced += 1
            if is_fraud:
                flagged_fraud += 1

            results.append(
                OfflineSyncItemResult(
                    idempotency_key=item.idempotency_key,
                    outcome="SYNCED",
                    validation_id=validation.id,
                    fraud_flag=is_fraud,
                    fraud_reasons=fraud_reasons,
                )
            )

        self._db.commit()
        return OfflineSyncResponse(
            synced=synced,
            duplicates_ignored=duplicates_ignored,
            flagged_fraud=flagged_fraud,
            rejected=rejected,
            results=results,
        )

    def list_resident_validations(
        self,
        resident_id: uuid.UUID,
        *,
        actor: AuthenticatedUser,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ValidationResponse]:
        if actor.role == UserRole.RESIDENT:
            actor_resident_id = resolve_actor_resident_id(actor)
            if resident_id != actor_resident_id:
                raise AuthorizationError(
                    "Residents can only view their own boarding validation history.",
                    code="FORBIDDEN_RESIDENT_ACCESS",
                )

        resident = self._resident_repo.get_by_id(resident_id)
        if resident is None:
            raise NotFoundError(
                f"Resident '{resident_id}' was not found.",
                code="RESIDENT_NOT_FOUND",
            )

        validations = self._validation_repo.list_by_resident(
            resident_id,
            limit=limit,
            offset=offset,
        )
        return [ValidationResponse.model_validate(item) for item in validations]
