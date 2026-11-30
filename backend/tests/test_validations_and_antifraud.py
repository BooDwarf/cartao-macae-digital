from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.crypto import (
    generate_resident_token_hash,
    load_private_key,
    sign_lease_certificate,
)
from app.models.bus_line import BusLine
from app.models.enums import SyncStatus, ValidationState
from app.models.validation import Validation


def _provision_digital_card(
    client: TestClient,
    resident_headers: dict[str, str],
    ecdsa_keypair_factory,
    *,
    device_model: str = "iPhone 15 Pro",
) -> tuple[dict, str, str]:
    priv_pem, pub_pem = ecdsa_keypair_factory()
    resp = client.post(
        "/cards/provision",
        headers=resident_headers,
        json={"public_key_pem": pub_pem, "device_model": device_model},
    )
    assert resp.status_code == 201, resp.text
    return resp.json(), priv_pem, pub_pem


def test_happy_path_tap_and_confirm_release_calculates_subsidy(
    client: TestClient,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Thiago Pereira Duarte")
    card_data, priv_pem, _ = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]
    nonce = "happy-path-nonce-001"

    tap_resp = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce),
        },
    )
    assert tap_resp.status_code == 200, tap_resp.text
    tap_body = tap_resp.json()
    assert tap_body["state"] == ValidationState.AWAITING_DRIVER_RELEASE.value
    assert Decimal(tap_body["passenger_fare_brl"]) == Decimal("1.00")
    assert Decimal(tap_body["full_fare_snapshot_brl"]) == Decimal("7.00")
    assert tap_body["expires_in_seconds"] == 60
    assert tap_body["idempotency_replayed"] is False

    validation_id = tap_body["validation_id"]
    confirm_resp = client.post(
        f"/validations/{validation_id}/confirm-release",
        headers=active_validator["headers"],
    )
    assert confirm_resp.status_code == 200, confirm_resp.text
    confirm_body = confirm_resp.json()
    assert confirm_body["state"] == ValidationState.COMPLETED.value
    assert confirm_body["sync_status"] == SyncStatus.ONLINE.value
    assert Decimal(confirm_body["passenger_paid_brl"]) == Decimal("1.00")
    assert Decimal(confirm_body["municipal_subsidy_brl"]) == Decimal("6.00")
    assert Decimal(confirm_body["full_fare_snapshot_brl"]) == Decimal("7.00")
    assert confirm_body["completed_at"] is not None

    # Resident can inspect their own completed trip in history
    history_resp = client.get(
        f"/residents/{resident['id']}/validations",
        headers=resident["headers"],
    )
    assert history_resp.status_code == 200
    assert len(history_resp.json()) == 1
    assert history_resp.json()[0]["id"] == validation_id


def test_tariff_snapshot_preserves_old_subsidy_and_applies_new_fare_to_new_trip(
    client: TestClient,
    db_session: Session,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Beatriz Nogueira Dias")
    card_data, priv_pem, _ = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]

    # Trip 1 at R$ 7.00 -> subsidy R$ 6.00
    nonce1 = "tariff-snap-nonce-001"
    tap1 = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce1,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce1),
        },
    )
    assert tap1.status_code == 200
    trip1_id = uuid.UUID(tap1.json()["validation_id"])

    confirm1 = client.post(
        f"/validations/{trip1_id}/confirm-release",
        headers=active_validator["headers"],
    )
    assert confirm1.status_code == 200
    assert Decimal(confirm1.json()["full_fare_snapshot_brl"]) == Decimal("7.00")
    assert Decimal(confirm1.json()["municipal_subsidy_brl"]) == Decimal("6.00")

    # Raise T11 full fare from R$ 7.00 -> R$ 8.00 and move trip 1 outside the 15-min anti-passback window
    bus_line_db = db_session.get(BusLine, uuid.UUID(bus_line_t11["id"]))
    assert bus_line_db is not None
    bus_line_db.full_fare_brl = Decimal("8.00")

    trip1_db = db_session.get(Validation, trip1_id)
    assert trip1_db is not None
    trip1_db.tapped_at = datetime.now(timezone.utc) - timedelta(minutes=20)
    db_session.commit()

    # Trip 2 at R$ 8.00 -> subsidy R$ 7.00
    nonce2 = "tariff-snap-nonce-002"
    tap2 = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce2,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce2),
        },
    )
    assert tap2.status_code == 200, tap2.text
    trip2_id = uuid.UUID(tap2.json()["validation_id"])

    confirm2 = client.post(
        f"/validations/{trip2_id}/confirm-release",
        headers=active_validator["headers"],
    )
    assert confirm2.status_code == 200, confirm2.text
    assert Decimal(confirm2.json()["full_fare_snapshot_brl"]) == Decimal("8.00")
    assert Decimal(confirm2.json()["passenger_paid_brl"]) == Decimal("1.00")
    assert Decimal(confirm2.json()["municipal_subsidy_brl"]) == Decimal("7.00")

    # Old trip snapshot and subsidy remain untouched in PostgreSQL
    db_session.expire_all()
    old_trip = db_session.get(Validation, trip1_id)
    assert old_trip is not None
    assert old_trip.full_fare_snapshot_brl == Decimal("7.00")
    assert old_trip.passenger_paid_brl == Decimal("1.00")
    assert old_trip.municipal_subsidy_brl == Decimal("6.00")


def test_driver_release_expiration_after_60s_and_driver_cancellation(
    client: TestClient,
    db_session: Session,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Rafael Campos Vieira")
    card_data, priv_pem, _ = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]

    # Scenario A: 60-second expiration
    nonce_exp = "expire-nonce-001"
    tap_exp = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce_exp,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce_exp),
        },
    )
    assert tap_exp.status_code == 200
    exp_validation_id = uuid.UUID(tap_exp.json()["validation_id"])

    # Backdate tapped_at by 61 seconds
    val_db = db_session.get(Validation, exp_validation_id)
    assert val_db is not None
    val_db.tapped_at = datetime.now(timezone.utc) - timedelta(seconds=61)
    db_session.commit()

    confirm_expired = client.post(
        f"/validations/{exp_validation_id}/confirm-release",
        headers=active_validator["headers"],
    )
    assert confirm_expired.status_code == 409
    assert confirm_expired.json()["code"] == "VALIDATION_EXPIRED"

    db_session.expire_all()
    expired_db = db_session.get(Validation, exp_validation_id)
    assert expired_db is not None
    assert expired_db.state == ValidationState.EXPIRED
    assert expired_db.passenger_paid_brl == Decimal("0.00")
    assert expired_db.municipal_subsidy_brl == Decimal("0.00")

    # Scenario B: Cancellation by driver (EXPIRED does not trigger anti-passback, so new tap succeeds)
    nonce_cancel = "cancel-nonce-002"
    tap_cancel = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce_cancel,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce_cancel),
        },
    )
    assert tap_cancel.status_code == 200, tap_cancel.text
    cancel_validation_id = tap_cancel.json()["validation_id"]

    cancel_resp = client.post(
        f"/validations/{cancel_validation_id}/cancel",
        headers=active_validator["headers"],
    )
    assert cancel_resp.status_code == 200, cancel_resp.text
    assert cancel_resp.json()["state"] == ValidationState.CANCELLED_BY_DRIVER.value
    assert Decimal(cancel_resp.json()["passenger_paid_brl"]) == Decimal("0.00")
    assert Decimal(cancel_resp.json()["municipal_subsidy_brl"]) == Decimal("0.00")

    # Confirming a cancelled validation is rejected with 409
    confirm_after_cancel = client.post(
        f"/validations/{cancel_validation_id}/confirm-release",
        headers=active_validator["headers"],
    )
    assert confirm_after_cancel.status_code == 409
    assert confirm_after_cancel.json()["code"] == "INVALID_VALIDATION_STATE"


def test_tap_idempotency_returns_200_without_duplicating_record(
    client: TestClient,
    db_session: Session,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Camila Barros Moura")
    card_data, priv_pem, _ = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]
    idem_key = str(uuid.uuid4())
    nonce = "idem-nonce-001"
    tap_payload = {
        "card_public_id": card_public_id,
        "bus_line_code": bus_line_t11["code"],
        "idempotency_key": idem_key,
        "challenge_nonce": nonce,
        "lease_certificate": card_data["lease_certificate"],
        "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce),
    }

    first_resp = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json=tap_payload,
    )
    assert first_resp.status_code == 200
    assert first_resp.json()["idempotency_replayed"] is False

    retry_resp = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json=tap_payload,
    )
    assert retry_resp.status_code == 200
    assert retry_resp.json()["idempotency_replayed"] is True
    assert retry_resp.json()["validation_id"] == first_resp.json()["validation_id"]

    total_rows = db_session.execute(
        select(func.count()).select_from(Validation).where(
            Validation.idempotency_key == uuid.UUID(idem_key)
        )
    ).scalar_one()
    assert total_rows == 1


def test_tap_replay_attack_with_new_idempotency_key_returns_409(
    client: TestClient,
    db_session: Session,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Eduardo Teixeira Pinto")
    card_data, priv_pem, _ = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]
    reused_nonce = "replayed-challenge-nonce-999"
    signature = sign_tap_challenge(priv_pem, card_public_id, reused_nonce)

    first_resp = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": reused_nonce,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": signature,
        },
    )
    assert first_resp.status_code == 200

    # Replay attempt: brand-new idempotency_key but SAME (card_id, challenge_nonce)
    replay_resp = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": reused_nonce,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": signature,
        },
    )
    assert replay_resp.status_code == 409
    assert replay_resp.json()["code"] == "REPLAY_DETECTED"

    total_for_card = db_session.execute(
        select(func.count()).select_from(Validation).where(
            Validation.card_id == uuid.UUID(card_data["id"])
        )
    ).scalar_one()
    assert total_for_card == 1


def test_zero_trust_rejects_tampered_signature_wrong_key_and_expired_lease(
    client: TestClient,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Patricia Gomes Farias")
    card_data, priv_pem, pub_pem = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]

    # 1. Tampered signature (signed for a different nonce)
    nonce1 = "zt-nonce-tampered"
    tampered_sig = sign_tap_challenge(priv_pem, card_public_id, "different-nonce")
    resp_tampered = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce1,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": tampered_sig,
        },
    )
    assert resp_tampered.status_code == 403
    assert resp_tampered.json()["state"] == ValidationState.DENIED.value
    assert resp_tampered.json()["denial_reason"] == "INVALID_DEVICE_SIGNATURE"

    # 2. Wrong ECDSA P-256 private key
    wrong_priv_pem, _ = ecdsa_keypair_factory()
    nonce2 = "zt-nonce-wrong-key"
    wrong_key_sig = sign_tap_challenge(wrong_priv_pem, card_public_id, nonce2)
    resp_wrong_key = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce2,
            "lease_certificate": card_data["lease_certificate"],
            "device_signature": wrong_key_sig,
        },
    )
    assert resp_wrong_key.status_code == 403
    assert resp_wrong_key.json()["state"] == ValidationState.DENIED.value
    assert resp_wrong_key.json()["denial_reason"] == "INVALID_DEVICE_SIGNATURE"

    # 3. Expired municipal Lease certificate
    expired_at = datetime.now(timezone.utc) - timedelta(minutes=10)
    expired_lease = sign_lease_certificate(
        {
            "card_public_id": card_public_id,
            "resident_token_hash": generate_resident_token_hash(resident["id"]),
            "user_public_key_pem": pub_pem,
            "lease_expires_at": expired_at.isoformat(),
        },
        expires_at=expired_at,
    )
    nonce3 = "zt-nonce-expired-lease"
    resp_expired = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce3,
            "lease_certificate": expired_lease,
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce3),
        },
    )
    assert resp_expired.status_code == 403
    assert resp_expired.json()["state"] == ValidationState.DENIED.value
    assert resp_expired.json()["denial_reason"] == "LEASE_EXPIRED"

    # 4. Rogue Lease signed by an attacker's private key instead of the municipal key
    rogue_priv_pem, _ = ecdsa_keypair_factory()
    future_exp = datetime.now(timezone.utc) + timedelta(days=15)
    rogue_lease = sign_lease_certificate(
        {
            "card_public_id": card_public_id,
            "resident_token_hash": generate_resident_token_hash(resident["id"]),
            "user_public_key_pem": pub_pem,
            "lease_expires_at": future_exp.isoformat(),
        },
        expires_at=future_exp,
        private_key=load_private_key(rogue_priv_pem),
    )
    nonce4 = "zt-nonce-rogue-lease"
    resp_rogue = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce4,
            "lease_certificate": rogue_lease,
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce4),
        },
    )
    assert resp_rogue.status_code == 403
    assert resp_rogue.json()["state"] == ValidationState.DENIED.value
    assert resp_rogue.json()["denial_reason"] == "INVALID_LEASE_CERTIFICATE"


def test_unified_antipassback_blocks_digital_after_physical_on_same_line_but_allows_other_line(
    client: TestClient,
    operator_headers: dict[str, str],
    bus_line_t11: dict,
    create_bus_line,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    bus_line_t21 = create_bus_line(
        code="T21",
        name="Terminal Lagomar x Terminal Central",
        full_fare_brl="7.00",
    )

    resident = create_active_resident(full_name="Andre Luiz Carvalho")
    resident_id = resident["id"]

    # Issue PHYSICAL card + DIGITAL card for the same resident
    physical_resp = client.post(
        "/cards/physical",
        headers=operator_headers,
        json={"resident_id": resident_id, "card_public_id": "MAC-APB001"},
    )
    assert physical_resp.status_code == 201
    physical_public_id = physical_resp.json()["card_public_id"]

    digital_card, priv_pem, _ = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    digital_public_id = digital_card["card_public_id"]

    # 1. Board on T11 with PHYSICAL card and complete release
    tap_phys = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": physical_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": "apb-phys-nonce-001",
        },
    )
    assert tap_phys.status_code == 200, tap_phys.text
    confirm_phys = client.post(
        f"/validations/{tap_phys.json()['validation_id']}/confirm-release",
        headers=active_validator["headers"],
    )
    assert confirm_phys.status_code == 200
    assert confirm_phys.json()["state"] == ValidationState.COMPLETED.value

    # 2. Attempt to board on SAME line T11 with DIGITAL card within 15 min -> 409 ANTI_PASSBACK_ACTIVE
    nonce_same_line = "apb-dig-same-line-002"
    tap_dig_same = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": digital_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce_same_line,
            "lease_certificate": digital_card["lease_certificate"],
            "device_signature": sign_tap_challenge(
                priv_pem, digital_public_id, nonce_same_line
            ),
        },
    )
    assert tap_dig_same.status_code == 409, tap_dig_same.text
    assert tap_dig_same.json()["state"] == ValidationState.DENIED.value
    assert tap_dig_same.json()["denial_reason"] == "ANTI_PASSBACK_ACTIVE"

    # 3. Boarding on DIFFERENT line T21 with DIGITAL card is allowed -> 200 AWAITING_DRIVER_RELEASE
    nonce_other_line = "apb-dig-other-line-003"
    tap_dig_other = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": digital_public_id,
            "bus_line_code": bus_line_t21["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce_other_line,
            "lease_certificate": digital_card["lease_certificate"],
            "device_signature": sign_tap_challenge(
                priv_pem, digital_public_id, nonce_other_line
            ),
        },
    )
    assert tap_dig_other.status_code == 200, tap_dig_other.text
    assert tap_dig_other.json()["state"] == ValidationState.AWAITING_DRIVER_RELEASE.value
