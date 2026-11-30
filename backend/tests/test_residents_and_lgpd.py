from __future__ import annotations

import uuid
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import lgpd
from app.models.audit_log import AuditLog
from app.models.enums import AuditActorType, ResidentStatus, SanctionStatus
from app.models.resident import Resident


@pytest.mark.parametrize(
    "invalid_cpf",
    [
        "52998224720",  # bad check digit
        "11111111111",  # repeated sequence
        "00000000000",  # all zeros
        "529.982.247-99",  # formatted bad check digits
        "1234567890a",  # non-numeric character
    ],
)
def test_register_resident_rejects_invalid_cpf(
    client: TestClient,
    invalid_cpf: str,
) -> None:
    response = client.post(
        "/residents",
        json={
            "cpf": invalid_cpf,
            "full_name": "Carlos Eduardo Santos",
            "residence_proof_issued_at": (date.today() - timedelta(days=10)).isoformat(),
        },
    )

    assert response.status_code == 422
    body = response.json()
    assert body.get("code") == "INVALID_CPF"


def test_register_resident_rejects_expired_or_future_residence_proof(
    client: TestClient,
    valid_cpf_factory,
) -> None:
    # 91 days old -> must be rejected (maximum is 90 days)
    expired_resp = client.post(
        "/residents",
        json={
            "cpf": valid_cpf_factory(),
            "full_name": "Ana Beatriz Oliveira",
            "residence_proof_issued_at": (date.today() - timedelta(days=91)).isoformat(),
        },
    )
    assert expired_resp.status_code == 422
    assert expired_resp.json()["code"] == "RESIDENCE_PROOF_EXPIRED"

    # Future date -> must be rejected
    future_resp = client.post(
        "/residents",
        json={
            "cpf": valid_cpf_factory(),
            "full_name": "Ana Beatriz Oliveira",
            "residence_proof_issued_at": (date.today() + timedelta(days=1)).isoformat(),
        },
    )
    assert future_resp.status_code == 422
    assert future_resp.json()["code"] == "RESIDENCE_PROOF_FUTURE_DATE"

    # Exact 90-day boundary -> accepted
    boundary_resp = client.post(
        "/residents",
        json={
            "cpf": valid_cpf_factory(),
            "full_name": "Ana Beatriz Oliveira",
            "residence_proof_issued_at": (date.today() - timedelta(days=90)).isoformat(),
        },
    )
    assert boundary_resp.status_code == 201
    assert boundary_resp.json()["status"] == ResidentStatus.PENDING_APPROVAL.value


def test_register_resident_rejects_duplicate_cpf_with_409(
    client: TestClient,
) -> None:
    raw_cpf = "52998224725"
    formatted_cpf = "529.982.247-25"
    proof_date = (date.today() - timedelta(days=5)).isoformat()

    first = client.post(
        "/residents",
        json={
            "cpf": raw_cpf,
            "full_name": "Joao Pedro Almeida",
            "residence_proof_issued_at": proof_date,
        },
    )
    assert first.status_code == 201

    # Duplicate using punctuated format must still collide on cpf_hash
    duplicate = client.post(
        "/residents",
        json={
            "cpf": formatted_cpf,
            "full_name": "Joao Pedro Almeida Outro",
            "residence_proof_issued_at": proof_date,
        },
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["code"] == "RESIDENT_CPF_ALREADY_EXISTS"


def test_lgpd_storage_and_masked_api_response(
    client: TestClient,
    db_session: Session,
) -> None:
    raw_cpf = "52998224725"
    response = client.post(
        "/residents",
        json={
            "cpf": "529.982.247-25",
            "full_name": "Fernanda Costa Lima",
            "residence_proof_issued_at": (date.today() - timedelta(days=12)).isoformat(),
        },
    )
    assert response.status_code == 201

    body = response.json()
    assert body["cpf_masked"] == "***.982.247-**"
    assert "cpf" not in body
    assert "cpf_hash" not in body
    assert "cpf_encrypted" not in body
    assert raw_cpf not in response.text

    resident_id = uuid.UUID(body["id"])
    db_resident = db_session.get(Resident, resident_id)
    assert db_resident is not None

    # Confirm plaintext CPF is never stored in either column
    assert raw_cpf not in db_resident.cpf_hash
    assert raw_cpf not in db_resident.cpf_encrypted
    assert len(db_resident.cpf_hash) == 64
    assert db_resident.cpf_hash == lgpd.hash_cpf(raw_cpf)
    assert lgpd.decrypt_cpf(db_resident.cpf_encrypted) == raw_cpf


def test_resident_approval_and_sanctions_generate_immutable_audit_logs(
    client: TestClient,
    db_session: Session,
    operator_headers: dict[str, str],
    admin_headers: dict[str, str],
    valid_cpf_factory,
) -> None:
    raw_cpf = valid_cpf_factory()
    reg_resp = client.post(
        "/residents",
        json={
            "cpf": raw_cpf,
            "full_name": "Roberto Carlos Nogueira",
            "residence_proof_issued_at": (date.today() - timedelta(days=20)).isoformat(),
        },
    )
    assert reg_resp.status_code == 201
    resident_id = uuid.UUID(reg_resp.json()["id"])
    assert reg_resp.json()["status"] == ResidentStatus.PENDING_APPROVAL.value
    assert reg_resp.json()["sanction_status"] == SanctionStatus.NONE.value

    # Approve PENDING_APPROVAL -> ACTIVE
    approve_resp = client.patch(
        f"/residents/{resident_id}/approve",
        headers=operator_headers,
        json={"notes": "Comprovante de energia conferido na Casa do Cartao."},
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["status"] == ResidentStatus.ACTIVE.value
    assert approve_resp.json()["cpf_masked"].startswith("***.")

    # Re-approving an already ACTIVE resident returns 409
    reapprove_resp = client.patch(
        f"/residents/{resident_id}/approve",
        headers=operator_headers,
    )
    assert reapprove_resp.status_code == 409
    assert reapprove_resp.json()["code"] == "INVALID_RESIDENT_STATUS_TRANSITION"

    # Apply SUSPENDED sanction
    suspend_resp = client.patch(
        f"/residents/{resident_id}/sanction",
        headers=operator_headers,
        json={
            "sanction_status": SanctionStatus.SUSPENDED.value,
            "reason": "Uso compartilhado do beneficio constatado em auditoria.",
        },
    )
    assert suspend_resp.status_code == 200
    assert suspend_resp.json()["sanction_status"] == SanctionStatus.SUSPENDED.value
    assert suspend_resp.json()["status"] == ResidentStatus.SUSPENDED.value

    # Escalate to PERMANENTLY_BANNED
    ban_resp = client.patch(
        f"/residents/{resident_id}/sanction",
        headers=operator_headers,
        json={
            "sanction_status": SanctionStatus.PERMANENTLY_BANNED.value,
            "reason": "Reincidencia grave prevista no Decreto 081/2018.",
        },
    )
    assert ban_resp.status_code == 200
    assert ban_resp.json()["sanction_status"] == SanctionStatus.PERMANENTLY_BANNED.value
    assert ban_resp.json()["status"] == ResidentStatus.SUSPENDED.value

    # Verify immutable audit_logs in PostgreSQL
    db_logs = list(
        db_session.execute(
            select(AuditLog)
            .where(AuditLog.entity_type == "resident", AuditLog.entity_id == resident_id)
            .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        )
        .scalars()
        .all()
    )
    actions = [log.action for log in db_logs]
    assert actions == [
        "RESIDENT_REGISTERED",
        "RESIDENT_APPROVED",
        "RESIDENT_SANCTIONED",
        "RESIDENT_SANCTIONED",
    ]
    assert db_logs[0].actor_type == AuditActorType.RESIDENT
    assert db_logs[1].actor_type == AuditActorType.OPERATOR
    assert db_logs[1].actor_id == "operador.casa.cartao"
    assert db_logs[2].details is not None
    assert db_logs[2].details["new_sanction_status"] == SanctionStatus.SUSPENDED.value
    assert db_logs[3].details is not None
    assert db_logs[3].details["new_sanction_status"] == SanctionStatus.PERMANENTLY_BANNED.value

    # Confirm admin endpoint exposes those audit logs as well
    api_logs_resp = client.get(
        "/admin/audit-logs",
        headers=admin_headers,
        params={"entity_type": "resident"},
    )
    assert api_logs_resp.status_code == 200
    api_actions = [item["action"] for item in api_logs_resp.json()]
    assert "RESIDENT_APPROVED" in api_actions
    assert "RESIDENT_SANCTIONED" in api_actions
