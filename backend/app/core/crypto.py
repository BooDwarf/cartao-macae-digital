from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Literal

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from app.core.config import settings

# NIST P-256 (SECP256R1) subgroup order n
_SECP256R1_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_COORDINATE_BYTES = 32
_LEASE_ISSUER = "cartao-macae-digital"
_LEASE_TOKEN_TYPE = "MACAE-LEASE+JWT"


@dataclass(frozen=True)
class MunicipalKeyPair:
    """Municipal ECDSA P-256 (SECP256R1) keypair used to sign offline Lease certificates."""

    private_key: ec.EllipticCurvePrivateKey
    public_key: ec.EllipticCurvePublicKey
    public_key_pem: str
    key_id: str


def generate_ecdsa_p256_keypair() -> tuple[str, str]:
    """Generate a new ECDSA P-256 (SECP256R1) keypair serialized in PEM format.

    Returns:
        (private_key_pem, public_key_pem)
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = export_public_key_pem(private_key.public_key())
    return private_pem, public_pem


def export_public_key_pem(public_key: ec.EllipticCurvePublicKey) -> str:
    """Serialize an ECDSA P-256 public key to SubjectPublicKeyInfo PEM (Web Crypto SPKI compatible)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def _normalize_pem_input(pem_or_b64: str) -> bytes:
    cleaned = pem_or_b64.strip().strip('"').strip("'").replace("\\n", "\n")
    if "-----BEGIN " in cleaned:
        return cleaned.encode("utf-8")
    try:
        decoded = base64.b64decode(cleaned, validate=True)
        if b"-----BEGIN " in decoded:
            return decoded
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Key data must be valid PEM or base64-encoded PEM.") from exc
    raise ValueError("Key data does not contain a valid PEM header.")


def load_private_key(pem_or_b64: str) -> ec.EllipticCurvePrivateKey:
    """Load and validate an ECDSA P-256 (SECP256R1) private key from PEM or base64-PEM."""
    pem_bytes = _normalize_pem_input(pem_or_b64)
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise ValueError("Private key must be an ECDSA P-256 (SECP256R1) key.")
    return key


def load_public_key(pem_or_b64: str) -> ec.EllipticCurvePublicKey:
    """Load and validate an ECDSA P-256 (SECP256R1) public key from PEM or base64-PEM."""
    pem_bytes = _normalize_pem_input(pem_or_b64)
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise ValueError("Public key must be an ECDSA P-256 (SECP256R1) key.")
    return key


def _derive_dev_municipal_private_key(seed: str) -> ec.EllipticCurvePrivateKey:
    """Deterministically derive a development-only ECDSA P-256 key from a seed.

    Keeps dev leases verifiable across uvicorn reloads without committing a raw PEM private key.
    """
    digest = hashlib.sha256(f"macae:dev-ecdsa-p256:{seed}".encode("utf-8")).digest()
    private_value = (int.from_bytes(digest, "big") % (_SECP256R1_ORDER - 1)) + 1
    return ec.derive_private_key(private_value, ec.SECP256R1())


@lru_cache(maxsize=1)
def get_municipal_keypair() -> MunicipalKeyPair:
    """Load the municipal ECDSA P-256 keypair from settings (or deterministic dev fallback)."""
    configured_pem = settings.municipal_private_key_pem.strip()
    if configured_pem:
        private_key = load_private_key(configured_pem)
    elif not settings.is_production:
        private_key = _derive_dev_municipal_private_key(settings.municipal_dev_key_seed)
    else:
        raise RuntimeError(
            "MUNICIPAL_PRIVATE_KEY_PEM must be explicitly configured in production."
        )

    public_key = private_key.public_key()
    return MunicipalKeyPair(
        private_key=private_key,
        public_key=public_key,
        public_key_pem=export_public_key_pem(public_key),
        key_id=settings.municipal_key_id,
    )


def get_municipal_public_key_pem() -> str:
    """Return the municipal ECDSA P-256 public key in SPKI PEM format for validators/clients."""
    return get_municipal_keypair().public_key_pem


def der_to_raw_ecdsa_p256(der_signature: bytes) -> bytes:
    """Convert an ASN.1 DER ECDSA P-256 signature to 64-byte IEEE P1363 (r || s) format.

    IEEE P1363 raw format is the native format produced/expected by Web Crypto API (Safari iOS / browsers).
    """
    r, s = decode_dss_signature(der_signature)
    return r.to_bytes(_P256_COORDINATE_BYTES, "big") + s.to_bytes(
        _P256_COORDINATE_BYTES, "big"
    )


def raw_to_der_ecdsa_p256(raw_signature: bytes) -> bytes:
    """Convert a 64-byte IEEE P1363 (r || s) ECDSA P-256 signature to ASN.1 DER format."""
    if len(raw_signature) != _P256_COORDINATE_BYTES * 2:
        raise ValueError("Raw ECDSA P-256 signature must be exactly 64 bytes (r || s).")
    r = int.from_bytes(raw_signature[:_P256_COORDINATE_BYTES], "big")
    s = int.from_bytes(raw_signature[_P256_COORDINATE_BYTES:], "big")
    return encode_dss_signature(r, s)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_bytes(
    data: bytes,
    private_key: ec.EllipticCurvePrivateKey | None = None,
    *,
    output_format: Literal["raw", "der"] = "raw",
) -> bytes:
    """Sign arbitrary bytes using ECDSA P-256 (SECP256R1) with SHA-256."""
    signer = private_key or get_municipal_keypair().private_key
    der_sig = signer.sign(data, ec.ECDSA(hashes.SHA256()))
    if output_format == "der":
        return der_sig
    return der_to_raw_ecdsa_p256(der_sig)


def verify_bytes(
    data: bytes,
    signature: bytes,
    public_key: ec.EllipticCurvePublicKey | str | None = None,
) -> bool:
    """Verify an ECDSA P-256 + SHA-256 signature (accepts both 64-byte IEEE P1363 raw and ASN.1 DER)."""
    if public_key is None:
        verifier = get_municipal_keypair().public_key
    elif isinstance(public_key, str):
        verifier = load_public_key(public_key)
    else:
        verifier = public_key

    try:
        der_sig = (
            raw_to_der_ecdsa_p256(signature)
            if len(signature) == _P256_COORDINATE_BYTES * 2
            else signature
        )
        verifier.verify(der_sig, data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def sign_payload(
    payload: dict[str, Any],
    private_key: ec.EllipticCurvePrivateKey | None = None,
) -> str:
    """Sign a canonical JSON payload with ECDSA P-256 + SHA-256 and return base64url raw (r || s) signature."""
    raw_sig = sign_bytes(
        _canonical_json_bytes(payload),
        private_key=private_key,
        output_format="raw",
    )
    return _b64url_encode(raw_sig)


def verify_payload(
    payload: dict[str, Any],
    signature_b64: str,
    public_key: ec.EllipticCurvePublicKey | str | None = None,
) -> bool:
    """Verify a base64url-encoded ECDSA P-256 signature over a canonical JSON payload."""
    try:
        signature_bytes = _b64url_decode(signature_b64)
    except Exception:  # noqa: BLE001
        return False
    return verify_bytes(
        _canonical_json_bytes(payload),
        signature_bytes,
        public_key=public_key,
    )


def _decode_b64_flexible(data: str) -> bytes:
    """Decode either standard base64 or base64url (with or without '=' padding)."""
    cleaned = data.strip()
    if not cleaned:
        raise ValueError("Signature cannot be empty.")
    padding = "=" * (-len(cleaned) % 4)
    normalized = cleaned.replace("-", "+").replace("_", "/") + padding
    return base64.b64decode(normalized.encode("ascii"), validate=True)


def sign_message(
    message: str,
    private_key: ec.EllipticCurvePrivateKey | str,
    *,
    output_format: Literal["raw", "der"] = "raw",
) -> str:
    """Sign a UTF-8 canonical string (e.g. '{card_public_id}:{challenge_nonce}') with ECDSA P-256."""
    signer = load_private_key(private_key) if isinstance(private_key, str) else private_key
    sig_bytes = sign_bytes(
        message.encode("utf-8"),
        private_key=signer,
        output_format=output_format,
    )
    return _b64url_encode(sig_bytes)


def verify_message_signature(
    message: str,
    signature_b64: str,
    public_key: ec.EllipticCurvePublicKey | str,
) -> bool:
    """Verify a base64/base64url ECDSA P-256 signature (raw P1363 or ASN.1 DER) over a UTF-8 string."""
    try:
        signature_bytes = _decode_b64_flexible(signature_b64)
        return verify_bytes(
            message.encode("utf-8"),
            signature_bytes,
            public_key=public_key,
        )
    except Exception:  # noqa: BLE001
        return False


def sign_lease_certificate(
    payload: dict[str, Any],
    *,
    expires_at: datetime | None = None,
    private_key: ec.EllipticCurvePrivateKey | None = None,
    key_id: str | None = None,
) -> str:
    """Sign an offline Lease certificate as a compact ES256 (ECDSA P-256 + SHA-256) JWS/JWT.

    Compatible with Web Crypto API (Safari iOS / Chrome / Firefox) and Secure Enclave verification.
    """
    keypair = get_municipal_keypair() if private_key is None else None
    signing_key = private_key or keypair.private_key  # type: ignore[union-attr]
    kid = key_id or (keypair.key_id if keypair is not None else settings.municipal_key_id)

    now_ts = int(datetime.now(timezone.utc).timestamp())
    claims: dict[str, Any] = {
        "iss": _LEASE_ISSUER,
        "iat": now_ts,
        **payload,
    }
    if expires_at is not None:
        exp_utc = (
            expires_at.replace(tzinfo=timezone.utc)
            if expires_at.tzinfo is None
            else expires_at.astimezone(timezone.utc)
        )
        claims["exp"] = int(exp_utc.timestamp())

    return jwt.encode(
        claims,
        signing_key,
        algorithm="ES256",
        headers={"kid": kid, "typ": _LEASE_TOKEN_TYPE},
    )


def verify_lease_certificate(
    token: str,
    *,
    public_key: ec.EllipticCurvePublicKey | str | None = None,
    verify_exp: bool = True,
) -> dict[str, Any]:
    """Verify an ES256 (ECDSA P-256 + SHA-256) Lease certificate and return its claims.

    Raises ValueError if the signature, issuer, or expiration is invalid.
    """
    if public_key is None:
        verifying_key = get_municipal_keypair().public_key
    elif isinstance(public_key, str):
        verifying_key = load_public_key(public_key)
    else:
        verifying_key = public_key

    try:
        decoded: dict[str, Any] = jwt.decode(
            token,
            verifying_key,
            algorithms=["ES256"],
            issuer=_LEASE_ISSUER,
            options={"verify_exp": verify_exp},
        )
        return decoded
    except jwt.PyJWTError as exc:
        raise ValueError(f"Invalid lease certificate: {exc}") from exc


def generate_resident_token_hash(
    resident_id: uuid.UUID | str,
    *,
    pepper: str | None = None,
) -> str:
    """Generate a pseudonymized HMAC-SHA256 resident token hash (safe for offline payloads/logs)."""
    secret_pepper = pepper if pepper is not None else settings.resident_token_pepper
    if not secret_pepper:
        raise ValueError("Resident token pepper is not configured.")
    message = f"macae:resident-token:v1:{resident_id}".encode("utf-8")
    return hmac.new(
        key=secret_pepper.encode("utf-8"),
        msg=message,
        digestmod=hashlib.sha256,
    ).hexdigest()


def hash_validator_api_key(
    api_key: str,
    *,
    pepper: str | None = None,
) -> str:
    """Compute a 64-char hex HMAC-SHA256 hash of a Prodata validator API key for DB storage."""
    if not api_key:
        raise ValueError("Validator API key cannot be empty.")
    secret_pepper = pepper if pepper is not None else settings.validator_api_key_pepper
    if not secret_pepper:
        raise ValueError("Validator API key pepper is not configured.")
    message = f"macae:validator-api-key:v1:{api_key}".encode("utf-8")
    return hmac.new(
        key=secret_pepper.encode("utf-8"),
        msg=message,
        digestmod=hashlib.sha256,
    ).hexdigest()


def generate_validator_api_key(
    *,
    prefix: str = "macae_val_",
    pepper: str | None = None,
) -> tuple[str, str]:
    """Generate a cryptographically secure random validator API key and its HMAC-SHA256 hash.

    Returns:
        (plaintext_api_key, api_key_hash)
    """
    plaintext_key = f"{prefix}{secrets.token_urlsafe(32)}"
    return plaintext_key, hash_validator_api_key(plaintext_key, pepper=pepper)


def verify_validator_api_key(
    api_key: str,
    expected_hash: str,
    *,
    pepper: str | None = None,
) -> bool:
    """Constant-time verification of a validator API key against its stored HMAC-SHA256 hash."""
    if not api_key or not expected_hash:
        return False
    candidate_hash = hash_validator_api_key(api_key, pepper=pepper)
    return hmac.compare_digest(candidate_hash, expected_hash)
