from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.crypto import verify_lease_certificate
from app.models.audit_log import AuditLog
from app.models.card import Card
from app.models.enums import CardStatus, CardType, ReactivationStatus, ValidationState
from app.models.resident import Resident


def test_device_binding_revokes_previous_digital_without_affecting_physical(
    client: TestClient,
    db_session: Session,
    operator_headers: dict[str, str],
    create_active_resident,
    ecdsa_keypair_factory,
) -> None:
    resident = create_active_resident(full_name="Lucas Mendes Ferreira")
    resident_id = resident["id"]
    resident_headers = resident["headers"]

    # Issue a PHYSICAL card first
    physical_resp = client.post(
        "/cards/physical",
        headers=operator_headers,
        json={"resident_id": resident_id, "card_public_id": "MAC-PHY001"},
    )
    assert physical_resp.status_code == 201, physical_resp.text
    physical_card_id = uuid.UUID(physical_resp.json()["id"])
    assert physical_resp.json()["card_type"] == CardType.PHYSICAL.value
    assert physical_resp.json()["status"] == CardStatus.ACTIVE.value

    # Provision 1st DIGITAL card
    _, pub1_pem = ecdsa_keypair_factory()
    digital1_resp = client.post(
        "/cards/provision",
        headers=resident_headers,
        json={
            "public_key_pem": pub1_pem,
            "device_model": "iPhone 15 Pro",
        },
    )
    assert digital1_resp.status_code == 201, digital1_resp.text
    digital1_body = digital1_resp.json()
    digital1_id = uuid.UUID(digital1_body["id"])
    assert digital1_body["status"] == CardStatus.ACTIVE.value
    assert digital1_body["revoked_previous_card_ids"] == []
    claims1 = verify_lease_certificate(digital1_body["lease_certificate"])
    assert claims1["card_public_id"] == digital1_body["card_public_id"]

    # Provision 2nd DIGITAL card (new phone) -> atomic Device Binding
    _, pub2_pem = ecdsa_keypair_factory()
    digital2_resp = client.post(
        "/cards/provision",
        headers=resident_headers,
        json={
            "public_key_pem": pub2_pem,
            "device_model": "Galaxy S24",
        },
    )
    assert digital2_resp.status_code == 201, digital2_resp.text
    digital2_body = digital2_resp.json()
    digital2_id = uuid.UUID(digital2_body["id"])
    assert digital2_body["status"] == CardStatus.ACTIVE.value
    assert digital2_body["revoked_previous_card_ids"] == [str(digital1_id)]

    # Verify PostgreSQL states directly
    db_session.expire_all()
    physical_db = db_session.get(Card, physical_card_id)
    digital1_db = db_session.get(Card, digital1_id)
    digital2_db = db_session.get(Card, digital2_id)

    assert physical_db is not None
    assert digital1_db is not None
    assert digital2_db is not None

    assert digital1_db.status == CardStatus.REVOKED
    assert digital1_db.revoked_at is not None
    assert digital2_db.status == CardStatus.ACTIVE
    assert physical_db.status == CardStatus.ACTIVE
    assert physical_db.revoked_at is None


def test_independent_digital_revocation_preserves_physical_and_populates_hotlist(
    client: TestClient,
    db_session: Session,
    operator_headers: dict[str, str],
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
) -> None:
    resident = create_active_resident(full_name="Juliana Rocha Tavares")
    resident_id = resident["id"]
    resident_headers = resident["headers"]

    # Issue PHYSICAL + DIGITAL cards
    physical_resp = client.post(
        "/cards/physical",
        headers=operator_headers,
        json={"resident_id": resident_id, "card_public_id": "MAC-PHY002"},
    )
    assert physical_resp.status_code == 201
    physical_id = uuid.UUID(physical_resp.json()["id"])
    physical_public_id = physical_resp.json()["card_public_id"]

    _, pub_pem = ecdsa_keypair_factory()
    digital_resp = client.post(
        "/cards/provision",
        headers=resident_headers,
        json={"public_key_pem": pub_pem, "device_model": "iPhone 14"},
    )
    assert digital_resp.status_code == 201
    digital_id = uuid.UUID(digital_resp.json()["id"])
    digital_public_id = digital_resp.json()["card_public_id"]

    # Revoke only the DIGITAL card (e.g., stolen smartphone)
    revoke_resp = client.patch(
        f"/cards/{digital_id}/revoke",
        headers=resident_headers,
        json={"reason": "Celular furtado no centro."},
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["status"] == CardStatus.REVOKED.value
    assert revoke_resp.json()["revoked_at"] is not None

    # Physical card remains ACTIVE
    db_session.expire_all()
    physical_db = db_session.get(Card, physical_id)
    assert physical_db is not None
    assert physical_db.status == CardStatus.ACTIVE
    assert physical_db.revoked_at is None

    # Validator hotlist contains the revoked DIGITAL card and NOT the ACTIVE PHYSICAL card
    hotlist_resp = client.get(
        f"/validators/{active_validator['device_code']}/hotlist",
        headers=active_validator["headers"],
    )
    assert hotlist_resp.status_code == 200, hotlist_resp.text
    hotlist = hotlist_resp.json()
    assert digital_public_id in hotlist["card_public_ids"]
    assert physical_public_id not in hotlist["card_public_ids"]
    assert "-----BEGIN PUBLIC KEY-----" in hotlist["municipal_public_key_pem"]

    matching_entries = [
        entry for entry in hotlist["entries"] if entry["card_public_id"] == digital_public_id
    ]
    assert len(matching_entries) == 1
    assert matching_entries[0]["status"] == CardStatus.REVOKED.value
    assert matching_entries[0]["revoked_at"] is not None


def test_inactivity_60_days_lock_and_assisted_reactivation_flow(
    client: TestClient,
    db_session: Session,
    operator_headers: dict[str, str],
    bus_line_t11: dict,
    active_validator: dict,
    create_active_resident,
    ecdsa_keypair_factory,
    sign_tap_challenge,
) -> None:
    resident = create_active_resident(full_name="Marcelo Ribeiro Souza")
    resident_id = uuid.UUID(resident["id"])
    resident_headers = resident["headers"]

    # Provision a DIGITAL card
    priv_pem, pub_pem = ecdsa_keypair_factory()
    digital_resp = client.post(
        "/cards/provision",
        headers=resident_headers,
        json={"public_key_pem": pub_pem, "device_model": "Pixel 8"},
    )
    assert digital_resp.status_code == 201
    card_data = digital_resp.json()
    card_id = uuid.UUID(card_data["id"])
    card_public_id = card_data["card_public_id"]
    lease_cert = card_data["lease_certificate"]

    # Simulate 61 days since last benefit usage
    db_resident = db_session.get(Resident, resident_id)
    assert db_resident is not None
    db_resident.last_benefit_used_at = datetime.now(timezone.utc) - timedelta(days=61)
    db_session.commit()

    # 1. Tap attempt must automatically lock card to INACTIVE_LOCKED (CARD_INACTIVE_60_DAYS)
    nonce1 = "inactivity-nonce-001"
    tap_resp = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce1,
            "lease_certificate": lease_cert,
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce1),
        },
    )
    assert tap_resp.status_code == 403, tap_resp.text
    assert tap_resp.json()["state"] == ValidationState.DENIED.value
    assert tap_resp.json()["denial_reason"] == "CARD_INACTIVE_60_DAYS"

    db_session.expire_all()
    locked_card = db_session.get(Card, card_id)
    assert locked_card is not None
    assert locked_card.status == CardStatus.INACTIVE_LOCKED

    # 2. Resident submits reactivation request with proof > 90 days -> rejected (422)
    expired_react_resp = client.post(
        f"/cards/{card_id}/reactivation-requests",
        headers=resident_headers,
        json={
            "new_proof_issued_at": (date.today() - timedelta(days=95)).isoformat(),
            "proof_document_url": "https://storage.macae.rj.gov.br/comprovantes/antigo.pdf",
        },
    )
    assert expired_react_resp.status_code == 422
    assert expired_react_resp.json()["code"] == "RESIDENCE_PROOF_EXPIRED"

    # 3. Resident submits reactivation request with valid proof (<= 90 days) -> accepted (201)
    valid_proof_date = date.today() - timedelta(days=10)
    valid_react_resp = client.post(
        f"/cards/{card_id}/reactivation-requests",
        headers=resident_headers,
        json={
            "new_proof_issued_at": valid_proof_date.isoformat(),
            "proof_document_url": "https://storage.macae.rj.gov.br/comprovantes/atualizado.pdf",
        },
    )
    assert valid_react_resp.status_code == 201, valid_react_resp.text
    react_data = valid_react_resp.json()
    request_id = uuid.UUID(react_data["id"])
    assert react_data["status"] == ReactivationStatus.PENDING_REVIEW.value

    # Operator sees the pending request in the review queue
    queue_resp = client.get(
        "/admin/reactivations",
        headers=operator_headers,
        params={"status": ReactivationStatus.PENDING_REVIEW.value},
    )
    assert queue_resp.status_code == 200
    assert any(item["id"] == str(request_id) for item in queue_resp.json())

    # 4. Operator approves reactivation -> card returns to ACTIVE
    review_resp = client.patch(
        f"/admin/reactivations/{request_id}/review",
        headers=operator_headers,
        json={
            "decision": ReactivationStatus.APPROVED.value,
            "review_notes": "Novo comprovante de residencia valido em Macae.",
        },
    )
    assert review_resp.status_code == 200, review_resp.text
    review_body = review_resp.json()
    assert review_body["status"] == ReactivationStatus.APPROVED.value
    assert review_body["reviewed_by_operator"] == "operador.casa.cartao"
    assert review_body["reviewed_at"] is not None

    db_session.expire_all()
    reactivated_card = db_session.get(Card, card_id)
    assert reactivated_card is not None
    assert reactivated_card.status == CardStatus.ACTIVE

    refreshed_resident = db_session.get(Resident, resident_id)
    assert refreshed_resident is not None
    assert refreshed_resident.residence_proof_issued_at == valid_proof_date
    assert refreshed_resident.last_benefit_used_at is not None
    assert (datetime.now(timezone.utc) - refreshed_resident.last_benefit_used_at) < timedelta(
        minutes=5
    )

    # 5. Verify audit logs recorded the lock, request, and approval
    audit_actions = set(
        db_session.execute(
            select(AuditLog.action).where(
                AuditLog.entity_id.in_([card_id, request_id])
            )
        )
        .scalars()
        .all()
    )
    assert {
        "CARD_LOCKED_INACTIVITY",
        "REACTIVATION_REQUESTED",
        "REACTIVATION_APPROVED",
    }.issubset(audit_actions)

    # 6. Card works again for boarding immediately after reactivation
    nonce2 = "inactivity-nonce-002"
    tap_after_resp = client.post(
        "/validations/tap",
        headers=active_validator["headers"],
        json={
            "card_public_id": card_public_id,
            "bus_line_code": bus_line_t11["code"],
            "idempotency_key": str(uuid.uuid4()),
            "challenge_nonce": nonce2,
            "lease_certificate": lease_cert,
            "device_signature": sign_tap_challenge(priv_pem, card_public_id, nonce2),
        },
    )
    assert tap_after_resp.status_code == 200, tap_after_resp.text
    assert tap_after_resp.json()["state"] == ValidationState.AWAITING_DRIVER_RELEASE.value
