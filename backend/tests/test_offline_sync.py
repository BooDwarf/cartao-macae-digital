from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.enums import SyncStatus, ValidationState
from app.models.validation import Validation


def _provision_digital_card(
    client: TestClient,
    resident_headers: dict[str, str],
    ecdsa_keypair_factory,
) -> tuple[dict, str]:
    priv_pem, pub_pem = ecdsa_keypair_factory()
    resp = client.post(
        "/cards/provision",
        headers=resident_headers,
        json={"public_key_pem": pub_pem, "device_model": "iPhone 15"},
    )
    assert resp.status_code == 201, resp.text
    return resp.json(), priv_pem


def test_offline_sync_valid_item_and_idempotent_duplicate_resend(
    client: TestClient,
    db_session: Session,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Gabriel Oliveira Ramos")
    card_data, priv_pem = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]

    idem_key = str(uuid.uuid4())
    nonce = "offline-valid-nonce-001"
    tapped_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    item = {
        "idempotency_key": idem_key,
        "card_public_id": card_public_id,
        "bus_line_code": bus_line_t11["code"],
        "challenge_nonce": nonce,
        "lease_certificate": card_data["lease_certificate"],
        "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce),
        "tapped_at": tapped_at.isoformat(),
        "completed": True,
    }

    # 1. First sync -> OFFLINE_SYNCED with subsidy R$ 6.00
    sync_resp = client.post(
        "/validations/sync",
        headers=active_validator["headers"],
        json={"items": [item]},
    )
    assert sync_resp.status_code == 200, sync_resp.text
    body = sync_resp.json()
    assert body["synced"] == 1
    assert body["duplicates_ignored"] == 0
    assert body["flagged_fraud"] == 0
    assert body["rejected"] == 0
    assert len(body["results"]) == 1
    assert body["results"][0]["outcome"] == "SYNCED"
    assert body["results"][0]["fraud_flag"] is False

    validation_id = uuid.UUID(body["results"][0]["validation_id"])
    db_val = db_session.get(Validation, validation_id)
    assert db_val is not None
    assert db_val.sync_status == SyncStatus.OFFLINE_SYNCED
    assert db_val.state == ValidationState.COMPLETED
    assert db_val.passenger_paid_brl == Decimal("1.00")
    assert db_val.municipal_subsidy_brl == Decimal("6.00")
    assert db_val.full_fare_snapshot_brl == Decimal("7.00")
    assert db_val.fraud_flag is False

    # 2. Resend the exact same item -> counted in duplicates_ignored without duplicating DB row
    resend_resp = client.post(
        "/validations/sync",
        headers=active_validator["headers"],
        json={"items": [item]},
    )
    assert resend_resp.status_code == 200, resend_resp.text
    resend_body = resend_resp.json()
    assert resend_body["synced"] == 0
    assert resend_body["duplicates_ignored"] == 1
    assert resend_body["flagged_fraud"] == 0
    assert resend_body["rejected"] == 0
    assert resend_body["results"][0]["outcome"] == "DUPLICATE_IGNORED"
    assert resend_body["results"][0]["validation_id"] == str(validation_id)

    row_count = db_session.execute(
        select(func.count()).select_from(Validation).where(
            Validation.idempotency_key == uuid.UUID(idem_key)
        )
    ).scalar_one()
    assert row_count == 1


def test_offline_sync_nonce_replay_is_rejected_without_breaking_other_valid_batch_items(
    client: TestClient,
    db_session: Session,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Larissa Monteiro Azevedo")
    card_data, priv_pem = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]

    now = datetime.now(timezone.utc)
    nonce_1 = "batch-nonce-001"
    nonce_2 = "batch-nonce-002"

    item_1 = {
        "idempotency_key": str(uuid.uuid4()),
        "card_public_id": card_public_id,
        "bus_line_code": bus_line_t11["code"],
        "challenge_nonce": nonce_1,
        "lease_certificate": card_data["lease_certificate"],
        "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce_1),
        "tapped_at": (now - timedelta(minutes=30)).isoformat(),
        "completed": True,
    }
    # Replay of nonce_1 with a brand-new idempotency_key inside the SAME batch
    replay_item = {
        "idempotency_key": str(uuid.uuid4()),
        "card_public_id": card_public_id,
        "bus_line_code": bus_line_t11["code"],
        "challenge_nonce": nonce_1,
        "lease_certificate": card_data["lease_certificate"],
        "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce_1),
        "tapped_at": (now - timedelta(minutes=25)).isoformat(),
        "completed": True,
    }
    # Another valid item after the rejected replay item -> must still succeed via savepoint isolation
    item_2 = {
        "idempotency_key": str(uuid.uuid4()),
        "card_public_id": card_public_id,
        "bus_line_code": bus_line_t11["code"],
        "challenge_nonce": nonce_2,
        "lease_certificate": card_data["lease_certificate"],
        "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce_2),
        "tapped_at": (now - timedelta(minutes=5)).isoformat(),
        "completed": True,
    }

    resp = client.post(
        "/validations/sync",
        headers=active_validator["headers"],
        json={"items": [item_1, replay_item, item_2]},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()

    assert body["synced"] == 2
    assert body["rejected"] == 1
    assert body["duplicates_ignored"] == 0
    assert [r["outcome"] for r in body["results"]] == ["SYNCED", "REJECTED", "SYNCED"]
    assert body["results"][1]["reason"] == "REPLAY_DETECTED"
    assert body["results"][0]["validation_id"] is not None
    assert body["results"][2]["validation_id"] is not None

    persisted_keys = set(
        db_session.execute(select(Validation.idempotency_key)).scalars().all()
    )
    assert persisted_keys == {
        uuid.UUID(item_1["idempotency_key"]),
        uuid.UUID(item_2["idempotency_key"]),
    }


def test_offline_sync_savepoint_recovers_from_db_unique_constraint_violation(
    client: TestClient,
    db_session: Session,
    monkeypatch,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    """Force PostgreSQL UniqueConstraint violation inside begin_nested() to prove savepoint isolation."""
    from app.repositories.validation_repository import ValidationRepository

    resident = create_active_resident(full_name="Daniela Ferreira Campos")
    card_data, priv_pem = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_public_id = card_data["card_public_id"]

    # Bypass pre-check so item 2 hits PostgreSQL uq_validations_card_id_challenge_nonce directly
    monkeypatch.setattr(
        ValidationRepository,
        "get_by_card_and_nonce",
        lambda self, card_id, challenge_nonce: None,
    )

    now = datetime.now(timezone.utc)
    nonce_1 = "savepoint-nonce-001"
    nonce_2 = "savepoint-nonce-002"

    item_1 = {
        "idempotency_key": str(uuid.uuid4()),
        "card_public_id": card_public_id,
        "bus_line_code": bus_line_t11["code"],
        "challenge_nonce": nonce_1,
        "lease_certificate": card_data["lease_certificate"],
        "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce_1),
        "tapped_at": (now - timedelta(minutes=25)).isoformat(),
        "completed": True,
    }
    colliding_item = {
        "idempotency_key": str(uuid.uuid4()),
        "card_public_id": card_public_id,
        "bus_line_code": bus_line_t11["code"],
        "challenge_nonce": nonce_1,
        "lease_certificate": card_data["lease_certificate"],
        "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce_1),
        "tapped_at": (now - timedelta(minutes=20)).isoformat(),
        "completed": True,
    }
    item_2 = {
        "idempotency_key": str(uuid.uuid4()),
        "card_public_id": card_public_id,
        "bus_line_code": bus_line_t11["code"],
        "challenge_nonce": nonce_2,
        "lease_certificate": card_data["lease_certificate"],
        "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce_2),
        "tapped_at": (now - timedelta(minutes=2)).isoformat(),
        "completed": True,
    }

    resp = client.post(
        "/validations/sync",
        headers=active_validator["headers"],
        json={"items": [item_1, colliding_item, item_2]},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["synced"] == 2
    assert body["rejected"] == 1
    assert [r["outcome"] for r in body["results"]] == ["SYNCED", "REJECTED", "SYNCED"]
    assert body["results"][1]["reason"] == "INTEGRITY_CONFLICT"

    persisted_keys = set(
        db_session.execute(select(Validation.idempotency_key)).scalars().all()
    )
    assert persisted_keys == {
        uuid.UUID(item_1["idempotency_key"]),
        uuid.UUID(item_2["idempotency_key"]),
    }


def test_offline_sync_flags_fraud_when_used_after_revocation(
    client: TestClient,
    db_session: Session,
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Bruno Henrique Machado")
    card_data, priv_pem = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    card_id = card_data["id"]
    card_public_id = card_data["card_public_id"]

    # Revoke the card in backend (bus is offline and has not fetched the hotlist yet)
    revoke_resp = client.patch(
        f"/cards/{card_id}/revoke",
        headers=resident["headers"],
        json={"reason": "Celular roubado em modo aviao."},
    )
    assert revoke_resp.status_code == 200
    revoked_at = datetime.fromisoformat(revoke_resp.json()["revoked_at"])

    # Offline tap occurs AFTER card.revoked_at while lease is still valid
    tapped_after_revoke = revoked_at + timedelta(minutes=3)
    nonce = "offline-post-revoke-001"
    sync_resp = client.post(
        "/validations/sync",
        headers=active_validator["headers"],
        json={
            "items": [
                {
                    "idempotency_key": str(uuid.uuid4()),
                    "card_public_id": card_public_id,
                    "bus_line_code": bus_line_t11["code"],
                    "challenge_nonce": nonce,
                    "lease_certificate": card_data["lease_certificate"],
                    "device_signature": sign_tap_challenge(
                        priv_pem, card_public_id, nonce
                    ),
                    "tapped_at": tapped_after_revoke.isoformat(),
                    "completed": True,
                }
            ]
        },
    )
    assert sync_resp.status_code == 200, sync_resp.text
    body = sync_resp.json()
    assert body["synced"] == 1
    assert body["flagged_fraud"] == 1
    assert body["rejected"] == 0

    result = body["results"][0]
    assert result["outcome"] == "SYNCED"
    assert result["fraud_flag"] is True
    assert "USED_AFTER_REVOCATION" in result["fraud_reasons"]

    validation_id = uuid.UUID(result["validation_id"])
    db_val = db_session.get(Validation, validation_id)
    assert db_val is not None
    assert db_val.fraud_flag is True
    assert db_val.sync_status == SyncStatus.OFFLINE_SYNCED

    fraud_log = db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "OFFLINE_FRAUD_DETECTED",
            AuditLog.entity_id == validation_id,
        )
    ).scalar_one_or_none()
    assert fraud_log is not None
    assert fraud_log.details is not None
    assert "USED_AFTER_REVOCATION" in fraud_log.details["fraud_reasons"]


def test_offline_sync_flags_fraud_on_cross_validator_antipassback_within_15_minutes(
    client: TestClient,
    db_session: Session,
    operator_headers: dict[str, str],
    bus_line_t11: dict,
    active_validator: dict,
    create_validator,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    validator_2 = create_validator(
        device_code="SIT-PRODATA-099",
        bus_line_id=bus_line_t11["id"],
        fleet_vehicle_code="BUS-1099",
    )

    resident = create_active_resident(full_name="Renata Cristina Alves")
    resident_id = resident["id"]

    # Resident has both PHYSICAL and DIGITAL cards
    phys_resp = client.post(
        "/cards/physical",
        headers=operator_headers,
        json={"resident_id": resident_id, "card_public_id": "MAC-XVAL01"},
    )
    assert phys_resp.status_code == 201
    physical_public_id = phys_resp.json()["card_public_id"]

    digital_card, priv_pem = _provision_digital_card(
        client,
        resident["headers"],
        ecdsa_keypair_factory,
    )
    digital_public_id = digital_card["card_public_id"]

    t0 = datetime.now(timezone.utc) - timedelta(minutes=10)

    # 1. First boarding on validator 1 (T11, PHYSICAL card) synced cleanly
    sync1 = client.post(
        "/validations/sync",
        headers=active_validator["headers"],
        json={
            "items": [
                {
                    "idempotency_key": str(uuid.uuid4()),
                    "card_public_id": physical_public_id,
                    "bus_line_code": bus_line_t11["code"],
                    "challenge_nonce": "xval-nonce-bus1",
                    "tapped_at": t0.isoformat(),
                    "completed": True,
                }
            ]
        },
    )
    assert sync1.status_code == 200, sync1.text
    assert sync1.json()["synced"] == 1
    assert sync1.json()["flagged_fraud"] == 0

    # 2. Second offline boarding on validator 2 (SAME line T11, SAME resident via DIGITAL card, 5 min later)
    nonce_bus2 = "xval-nonce-bus2"
    sync2 = client.post(
        "/validations/sync",
        headers=validator_2["headers"],
        json={
            "items": [
                {
                    "idempotency_key": str(uuid.uuid4()),
                    "card_public_id": digital_public_id,
                    "bus_line_code": bus_line_t11["code"],
                    "challenge_nonce": nonce_bus2,
                    "lease_certificate": digital_card["lease_certificate"],
                    "device_signature": sign_tap_challenge(
                        priv_pem, digital_public_id, nonce_bus2
                    ),
                    "tapped_at": (t0 + timedelta(minutes=5)).isoformat(),
                    "completed": True,
                }
            ]
        },
    )
    assert sync2.status_code == 200, sync2.text
    body2 = sync2.json()
    assert body2["synced"] == 1
    assert body2["flagged_fraud"] == 1
    assert body2["rejected"] == 0

    result2 = body2["results"][0]
    assert result2["outcome"] == "SYNCED"
    assert result2["fraud_flag"] is True
    assert "CROSS_VALIDATOR_ANTI_PASSBACK" in result2["fraud_reasons"]

    validation_id = uuid.UUID(result2["validation_id"])
    db_val = db_session.get(Validation, validation_id)
    assert db_val is not None
    assert db_val.fraud_flag is True
    assert db_val.sync_status == SyncStatus.OFFLINE_SYNCED

    fraud_log = db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "OFFLINE_FRAUD_DETECTED",
            AuditLog.entity_id == validation_id,
        )
    ).scalar_one_or_none()
    assert fraud_log is not None
    assert fraud_log.details is not None
    assert "CROSS_VALIDATOR_ANTI_PASSBACK" in fraud_log.details["fraud_reasons"]
