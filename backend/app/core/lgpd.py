from __future__ import annotations

import base64
import hashlib
import hmac
import re

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings

_ALLOWED_CPF_CHARS_RE = re.compile(r"^[\d.\-\s]+$")


def normalize_cpf(raw_cpf: str) -> str:
    """Strip standard CPF punctuation ('.', '-', whitespace) and return raw digits.

    Raises ValueError if non-numeric/unexpected characters are present or length != 11.
    """
    if not isinstance(raw_cpf, str):
        raise ValueError("CPF must be a string.")

    stripped = raw_cpf.strip()
    if not stripped or not _ALLOWED_CPF_CHARS_RE.match(stripped):
        raise ValueError("CPF contains invalid characters.")

    digits = re.sub(r"\D", "", stripped)
    if len(digits) != 11:
        raise ValueError("CPF must contain exactly 11 digits.")

    return digits


def is_valid_cpf(raw_cpf: str) -> bool:
    """Validate Brazilian CPF mathematically using the official Modulo-11 check digits."""
    try:
        digits = normalize_cpf(raw_cpf)
    except ValueError:
        return False

    # Reject trivial repeated sequences (e.g. 00000000000, 11111111111, ...)
    if len(set(digits)) == 1:
        return False

    # First check digit (10th digit)
    first_sum = sum(int(digits[idx]) * (10 - idx) for idx in range(9))
    first_digit = (first_sum * 10) % 11
    if first_digit == 10:
        first_digit = 0
    if int(digits[9]) != first_digit:
        return False

    # Second check digit (11th digit)
    second_sum = sum(int(digits[idx]) * (11 - idx) for idx in range(10))
    second_digit = (second_sum * 10) % 11
    if second_digit == 10:
        second_digit = 0
    if int(digits[10]) != second_digit:
        return False

    return True


def validate_cpf(raw_cpf: str) -> str:
    """Validate a CPF and return its normalized 11-digit string, or raise ValueError."""
    if not is_valid_cpf(raw_cpf):
        raise ValueError("Invalid CPF: mathematical check digits failed.")
    return normalize_cpf(raw_cpf)


def mask_cpf(raw_cpf: str) -> str:
    """Return an LGPD-safe masked representation of a CPF (e.g. '***.456.789-**')."""
    digits = normalize_cpf(raw_cpf)
    return f"***.{digits[3:6]}.{digits[6:9]}-**"


def hash_cpf(raw_cpf: str, *, pepper: str | None = None) -> str:
    """Generate a deterministic 64-char hex HMAC-SHA256 hash of a valid CPF using a server pepper."""
    normalized = validate_cpf(raw_cpf)
    secret_pepper = pepper if pepper is not None else settings.cpf_hash_pepper
    if not secret_pepper:
        raise ValueError("CPF hash pepper is not configured.")

    return hmac.new(
        key=secret_pepper.encode("utf-8"),
        msg=normalized.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()


def generate_fernet_key() -> str:
    """Generate a new URL-safe base64-encoded 32-byte Fernet encryption key."""
    return Fernet.generate_key().decode("utf-8")


def _derive_dev_fernet_key() -> bytes:
    """Deterministically derive a development-only 32-byte URL-safe base64 Fernet key in memory."""
    digest = hashlib.sha256(
        f"macae:dev-cpf-fernet:v1:{settings.cpf_hash_pepper}".encode("utf-8")
    ).digest()
    return base64.urlsafe_b64encode(digest)


def resolve_cpf_encryption_key(key: str | None = None) -> bytes:
    """Resolve the active Fernet key bytes, deriving deterministically only in development."""
    raw_key = (key if key is not None else settings.cpf_encryption_key).strip()
    if raw_key:
        return raw_key.encode("utf-8")
    if settings.is_development:
        return _derive_dev_fernet_key()
    raise ValueError(
        "CPF_ENCRYPTION_KEY must be explicitly configured when environment is not 'development'."
    )


def _build_fernet(key: str | None = None) -> Fernet:
    key_bytes = resolve_cpf_encryption_key(key)
    try:
        return Fernet(key_bytes)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "Invalid CPF_ENCRYPTION_KEY: must be a 32-byte URL-safe base64-encoded Fernet key."
        ) from exc


def encrypt_cpf(raw_cpf: str, *, key: str | None = None) -> str:
    """Reversibly encrypt a valid CPF using Fernet (AES-128-CBC + HMAC-SHA256) for LGPD compliance."""
    normalized = validate_cpf(raw_cpf)
    fernet = _build_fernet(key)
    return fernet.encrypt(normalized.encode("utf-8")).decode("utf-8")


def decrypt_cpf(cpf_encrypted: str, *, key: str | None = None) -> str:
    """Decrypt a Fernet-encrypted CPF ciphertext back to its 11-digit string."""
    if not cpf_encrypted:
        raise ValueError("Encrypted CPF token cannot be empty.")
    fernet = _build_fernet(key)
    try:
        return fernet.decrypt(cpf_encrypted.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Failed to decrypt CPF: invalid token or encryption key.") from exc
