from __future__ import annotations

import itertools
import os
import re
import subprocess
import sys
import uuid
from collections.abc import Callable, Generator
from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.engine.url import URL, make_url
from sqlalchemy.orm import Session, sessionmaker

from app.core.auth import UserRole
from app.core.config import settings
from app.core.crypto import generate_ecdsa_p256_keypair, sign_message
from app.core.database import get_db
from app.main import app

BACKEND_DIR = Path(__file__).resolve().parents[1]
_VALID_DB_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

# All application tables truncated between tests to guarantee deterministic, order-independent runs.
_TABLES_TO_TRUNCATE = (
    "audit_logs",
    "reactivation_requests",
    "validations",
    "validators",
    "cards",
    "bus_lines",
    "residents",
)


def _resolve_test_database_url() -> URL:
    """Resolve an isolated PostgreSQL database URL that never wipes development data."""
    explicit_test_url = os.getenv("TEST_DATABASE_URL", "").strip()
    if explicit_test_url:
        return make_url(explicit_test_url)

    base_raw = os.getenv("DATABASE_URL", "").strip() or settings.database_url
    base_url = make_url(base_raw)
    if not base_url.database:
        raise RuntimeError("DATABASE_URL must specify a database name.")

    db_name = base_url.database
    if not db_name.endswith("_test"):
        db_name = f"{db_name}_test"

    return base_url.set(database=db_name)


def _ensure_test_database_exists(test_url: URL) -> None:
    """Create the isolated PostgreSQL test database if it does not already exist."""
    db_name = test_url.database or ""
    if not _VALID_DB_NAME_RE.match(db_name):
        raise ValueError(f"Unsafe PostgreSQL test database name: {db_name!r}")

    admin_url = test_url.set(database="postgres")
    admin_engine = create_engine(
        admin_url,
        isolation_level="AUTOCOMMIT",
        pool_pre_ping=True,
        future=True,
    )
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :dbname"),
                {"dbname": db_name},
            ).scalar_one_or_none()
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    finally:
        admin_engine.dispose()


def _run_alembic_upgrade(test_url: URL) -> None:
    """Apply Alembic migrations to head on the isolated test database."""
    env = os.environ.copy()
    env["DATABASE_URL"] = test_url.render_as_string(hide_password=False)
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(BACKEND_DIR),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


def _ensure_valid_test_fernet_key() -> None:
    """Ensure settings.cpf_encryption_key is a valid Fernet key during test execution."""
    try:
        Fernet(settings.cpf_encryption_key.encode("utf-8"))
    except Exception:  # noqa: BLE001
        settings.cpf_encryption_key = Fernet.generate_key().decode("utf-8")


def _generate_valid_cpf(seed: int) -> str:
    """Deterministically generate a mathematically valid Brazilian CPF (Modulo-11)."""
    base_num = (100_000_000 + (seed * 7919)) % 999_999_999
    nine_digits = f"{base_num:09d}"
    if len(set(nine_digits)) == 1:
        nine_digits = f"{(base_num + 12345) % 999_999_999:09d}"

    digits = [int(ch) for ch in nine_digits]

    first_sum = sum(digits[i] * (10 - i) for i in range(9))
    first_check = (first_sum * 10) % 11
    if first_check == 10:
        first_check = 0
    digits.append(first_check)

    second_sum = sum(digits[i] * (11 - i) for i in range(10))
    second_check = (second_sum * 10) % 11
    if second_check == 10:
        second_check = 0
    digits.append(second_check)

    return "".join(str(d) for d in digits)


@pytest.fixture(scope="session")
def test_engine() -> Generator[Engine, None, None]:
    """Session-scoped SQLAlchemy engine pointed at an isolated PostgreSQL test database."""
    _ensure_valid_test_fernet_key()
    test_url = _resolve_test_database_url()
    _ensure_test_database_exists(test_url)
    _run_alembic_upgrade(test_url)

    engine = create_engine(
        test_url,
        pool_pre_ping=True,
        future=True,
    )
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="session")
def session_factory(test_engine: Engine) -> sessionmaker[Session]:
    """Session factory bound to the isolated PostgreSQL test database."""
    return sessionmaker(
        bind=test_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


def _truncate_all_tables(engine: Engine) -> None:
    tables_sql = ", ".join(_TABLES_TO_TRUNCATE)
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE TABLE {tables_sql} RESTART IDENTITY CASCADE"))


@pytest.fixture(autouse=True)
def clean_database(test_engine: Engine) -> Generator[None, None, None]:
    """Guarantee a clean PostgreSQL state before and after every single test."""
    _truncate_all_tables(test_engine)
    yield
    _truncate_all_tables(test_engine)


@pytest.fixture
def db_session(
    session_factory: sessionmaker[Session],
) -> Generator[Session, None, None]:
    """Direct SQLAlchemy session for database-level assertions and test state setup."""
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client(
    session_factory: sessionmaker[Session],
) -> Generator[TestClient, None, None]:
    """FastAPI TestClient whose get_db dependency is bound to the isolated PostgreSQL test DB."""

    def _override_get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)


# ---------------------------------------------------------------------------
# Auth JWT fixtures (ADMIN, OPERATOR, RESIDENT)
# ---------------------------------------------------------------------------


@pytest.fixture
def issue_jwt(client: TestClient) -> Callable[..., str]:
    """Helper to mint a development JWT via POST /auth/login."""

    def _issue(
        *,
        role: UserRole,
        identifier: str | None = None,
        full_name: str | None = None,
        resident_id: uuid.UUID | str | None = None,
    ) -> str:
        payload: dict[str, Any] = {"role": role.value}
        if identifier is not None:
            payload["identifier"] = identifier
        if full_name is not None:
            payload["full_name"] = full_name
        if resident_id is not None:
            payload["resident_id"] = str(resident_id)

        response = client.post("/auth/login", json=payload)
        assert response.status_code == 200, response.text
        return str(response.json()["access_token"])

    return _issue


@pytest.fixture
def admin_token(issue_jwt: Callable[..., str]) -> str:
    return issue_jwt(
        role=UserRole.ADMIN,
        identifier="admin.sit.macae",
        full_name="Administrador SIT Macae",
    )


@pytest.fixture
def admin_headers(admin_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def operator_token(issue_jwt: Callable[..., str]) -> str:
    return issue_jwt(
        role=UserRole.OPERATOR,
        identifier="operador.casa.cartao",
        full_name="Operador Casa do Cartao",
    )


@pytest.fixture
def operator_headers(operator_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {operator_token}"}


@pytest.fixture
def resident_token_factory(issue_jwt: Callable[..., str]) -> Callable[..., str]:
    """Factory that issues a RESIDENT JWT bound to a specific resident_id."""

    def _make(
        resident_id: uuid.UUID | str,
        *,
        full_name: str = "Morador Teste Macae",
    ) -> str:
        return issue_jwt(
            role=UserRole.RESIDENT,
            identifier=str(resident_id),
            full_name=full_name,
            resident_id=resident_id,
        )

    return _make


@pytest.fixture
def resident_headers_factory(
    resident_token_factory: Callable[..., str],
) -> Callable[..., dict[str, str]]:
    """Factory that returns Bearer Authorization headers for a specific resident."""

    def _make(
        resident_id: uuid.UUID | str,
        *,
        full_name: str = "Morador Teste Macae",
    ) -> dict[str, str]:
        token = resident_token_factory(resident_id, full_name=full_name)
        return {"Authorization": f"Bearer {token}"}

    return _make


# ---------------------------------------------------------------------------
# Cryptographic & domain data helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def valid_cpf_factory() -> Callable[[], str]:
    """Yield unique, mathematically valid 11-digit Brazilian CPFs."""
    counter = itertools.count(1)

    def _next_cpf() -> str:
        return _generate_valid_cpf(next(counter))

    return _next_cpf


@pytest.fixture
def ecdsa_keypair_factory() -> Callable[[], tuple[str, str]]:
    """Generate fresh ECDSA P-256 (SECP256R1) (private_key_pem, public_key_pem) pairs."""

    def _make() -> tuple[str, str]:
        return generate_ecdsa_p256_keypair()

    return _make


@pytest.fixture
def sign_tap_challenge() -> Callable[..., str]:
    """Sign canonical '{card_public_id}:{challenge_nonce}' with an ECDSA P-256 private key."""

    def _sign(
        private_key_pem: str,
        card_public_id: str,
        challenge_nonce: str,
        *,
        output_format: str = "raw",
    ) -> str:
        canonical = f"{card_public_id.strip().upper()}:{challenge_nonce.strip()}"
        return sign_message(
            canonical,
            private_key_pem,
            output_format=output_format,  # type: ignore[arg-type]
        )

    return _sign


@pytest.fixture
def create_bus_line(
    client: TestClient,
    admin_headers: dict[str, str],
) -> Callable[..., dict[str, Any]]:
    """Create a SIT Macaé bus line via POST /bus-lines."""

    def _create(
        *,
        code: str = "T11",
        name: str = "Terminal Central x Cavaleiros",
        full_fare_brl: Decimal | str = "7.00",
        is_active: bool = True,
    ) -> dict[str, Any]:
        response = client.post(
            "/bus-lines",
            headers=admin_headers,
            json={
                "code": code,
                "name": name,
                "full_fare_brl": str(full_fare_brl),
                "is_active": is_active,
            },
        )
        assert response.status_code == 201, response.text
        return response.json()

    return _create


@pytest.fixture
def bus_line_t11(create_bus_line: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    """Standard SIT Macaé line T11 with full fare R$ 7.00."""
    return create_bus_line(
        code="T11",
        name="Terminal Central x Cavaleiros",
        full_fare_brl="7.00",
        is_active=True,
    )


@pytest.fixture
def create_validator(
    client: TestClient,
    admin_headers: dict[str, str],
) -> Callable[..., dict[str, Any]]:
    """Provision a Prodata validator via POST /validators and return payload + auth headers."""

    def _create(
        *,
        device_code: str = "SIT-PRODATA-042",
        hardware_model: str = "APD Prodata",
        bus_line_id: str | None = None,
        fleet_vehicle_code: str | None = "BUS-1042",
        status: str = "ACTIVE",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "device_code": device_code,
            "hardware_model": hardware_model,
            "fleet_vehicle_code": fleet_vehicle_code,
            "status": status,
        }
        if bus_line_id is not None:
            body["bus_line_id"] = bus_line_id

        response = client.post(
            "/validators",
            headers=admin_headers,
            json=body,
        )
        assert response.status_code == 201, response.text
        data = response.json()
        data["headers"] = {"X-Validator-Api-Key": data["api_key"]}
        return data

    return _create


@pytest.fixture
def active_validator(
    create_validator: Callable[..., dict[str, Any]],
    bus_line_t11: dict[str, Any],
) -> dict[str, Any]:
    """Active Prodata validator assigned to line T11 with ready-to-use X-Validator-Api-Key."""
    return create_validator(
        device_code="SIT-PRODATA-042",
        bus_line_id=bus_line_t11["id"],
        fleet_vehicle_code="BUS-1042",
    )


@pytest.fixture
def create_active_resident(
    client: TestClient,
    operator_headers: dict[str, str],
    resident_headers_factory: Callable[..., dict[str, str]],
    valid_cpf_factory: Callable[[], str],
) -> Callable[..., dict[str, Any]]:
    """Register and approve an ACTIVE municipal resident and attach their CPF and JWT headers."""

    def _create(
        *,
        cpf: str | None = None,
        full_name: str = "Maria Clara Silva",
        proof_days_ago: int = 15,
    ) -> dict[str, Any]:
        raw_cpf = cpf or valid_cpf_factory()
        proof_date = (date.today() - timedelta(days=proof_days_ago)).isoformat()

        reg_resp = client.post(
            "/residents",
            json={
                "cpf": raw_cpf,
                "full_name": full_name,
                "residence_proof_issued_at": proof_date,
            },
        )
        assert reg_resp.status_code == 201, reg_resp.text
        resident_id = reg_resp.json()["id"]

        approve_resp = client.patch(
            f"/residents/{resident_id}/approve",
            headers=operator_headers,
            json={"notes": "Cadastro aprovado em teste automatizado."},
        )
        assert approve_resp.status_code == 200, approve_resp.text
        data = approve_resp.json()
        data["raw_cpf"] = raw_cpf
        data["headers"] = resident_headers_factory(resident_id, full_name=full_name)
        return data

    return _create
