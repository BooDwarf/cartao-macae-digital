from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from functools import lru_cache
from typing import Any

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.crypto import hash_validator_api_key, verify_validator_api_key
from app.core.database import get_db
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.models.enums import AuditActorType, ValidatorStatus
from app.models.validator import Validator
from app.repositories.validator_repository import ValidatorRepository

_JWT_ISSUER = "cartao-macae-digital"

bearer_scheme = HTTPBearer(auto_error=False)
validator_api_key_header = APIKeyHeader(
    name="X-Validator-Api-Key",
    auto_error=False,
)


class UserRole(StrEnum):
    """Application authorization roles."""

    ADMIN = "ADMIN"
    OPERATOR = "OPERATOR"
    RESIDENT = "RESIDENT"


@dataclass(frozen=True)
class AuthenticatedUser:
    """Normalized identity returned by any AuthProvider (Local JWT or future Gov.br OIDC)."""

    subject: str
    role: UserRole
    full_name: str | None = None
    provider: str = "local"
    resident_id: uuid.UUID | None = None

    @property
    def audit_actor_type(self) -> AuditActorType:
        """Map application role to the immutable PostgreSQL audit_actor_type_enum."""
        if self.role == UserRole.RESIDENT:
            return AuditActorType.RESIDENT
        return AuditActorType.OPERATOR


@dataclass(frozen=True)
class IssuedToken:
    """Token bundle returned upon authentication."""

    access_token: str
    expires_in: int
    user: AuthenticatedUser
    token_type: str = "bearer"


class AuthProvider(ABC):
    """Abstract authentication port designed for clean replacement with Gov.br OIDC.

    In production, a `GovBrOIDCAuthProvider` can implement this interface by verifying
    Gov.br RS256 OIDC ID/access tokens via JWKS (requiring Prata/Ouro reliability level)
    and mapping claims into `AuthenticatedUser`, without changing routes or services.
    """

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable identifier of the authentication provider."""

    @abstractmethod
    def authenticate_dev(
        self,
        *,
        identifier: str | None,
        role: UserRole,
        full_name: str | None = None,
        resident_id: uuid.UUID | None = None,
    ) -> IssuedToken:
        """Issue a development/testing JWT for a given role."""

    @abstractmethod
    def verify_token(self, token: str) -> AuthenticatedUser:
        """Verify an incoming bearer token and return the normalized authenticated user."""


class LocalAuthProvider(AuthProvider):
    """Development/MVP JWT AuthProvider backed by PyJWT (HS256)."""

    def __init__(
        self,
        *,
        secret_key: str | None = None,
        algorithm: str | None = None,
        expire_minutes: int | None = None,
        allow_dev_login: bool | None = None,
    ) -> None:
        self._secret_key = secret_key or settings.jwt_secret_key
        self._algorithm = algorithm or settings.jwt_algorithm
        self._expire_minutes = (
            expire_minutes
            if expire_minutes is not None
            else settings.jwt_access_token_expire_minutes
        )
        self._allow_dev_login = (
            (not settings.is_production)
            if allow_dev_login is None
            else allow_dev_login
        )

    @property
    def provider_name(self) -> str:
        return "local-jwt"

    def issue_token(
        self,
        *,
        subject: str,
        role: UserRole,
        full_name: str | None = None,
        resident_id: uuid.UUID | None = None,
        expires_minutes: int | None = None,
    ) -> IssuedToken:
        ttl_minutes = (
            expires_minutes if expires_minutes is not None else self._expire_minutes
        )
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(minutes=ttl_minutes)

        claims: dict[str, Any] = {
            "iss": _JWT_ISSUER,
            "sub": subject,
            "role": role.value,
            "provider": self.provider_name,
            "iat": int(now.timestamp()),
            "exp": int(expires_at.timestamp()),
        }
        if full_name:
            claims["full_name"] = full_name
        if resident_id is not None:
            claims["resident_id"] = str(resident_id)

        access_token = jwt.encode(
            claims,
            self._secret_key,
            algorithm=self._algorithm,
        )
        user = AuthenticatedUser(
            subject=subject,
            role=role,
            full_name=full_name,
            provider=self.provider_name,
            resident_id=resident_id,
        )
        return IssuedToken(
            access_token=access_token,
            expires_in=ttl_minutes * 60,
            user=user,
        )

    def authenticate_dev(
        self,
        *,
        identifier: str | None,
        role: UserRole,
        full_name: str | None = None,
        resident_id: uuid.UUID | None = None,
    ) -> IssuedToken:
        if not self._allow_dev_login:
            raise AuthorizationError(
                "Development test login is disabled in production environment."
            )

        cleaned_subject = (identifier or "").strip() or f"dev-{role.value.lower()}"
        return self.issue_token(
            subject=cleaned_subject,
            role=role,
            full_name=full_name,
            resident_id=resident_id,
        )

    def verify_token(self, token: str) -> AuthenticatedUser:
        if not token:
            raise AuthenticationError("Missing bearer token.")

        try:
            payload: dict[str, Any] = jwt.decode(
                token,
                self._secret_key,
                algorithms=[self._algorithm],
                issuer=_JWT_ISSUER,
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("Authentication token has expired.") from exc
        except jwt.PyJWTError as exc:
            raise AuthenticationError("Invalid authentication token.") from exc

        subject = payload.get("sub")
        raw_role = payload.get("role")
        if not isinstance(subject, str) or not subject:
            raise AuthenticationError("Token is missing subject claim.")

        try:
            role = UserRole(str(raw_role))
        except ValueError as exc:
            raise AuthenticationError("Token contains an unsupported role.") from exc

        raw_resident_id = payload.get("resident_id")
        resident_uuid: uuid.UUID | None = None
        if raw_resident_id is not None:
            try:
                resident_uuid = uuid.UUID(str(raw_resident_id))
            except ValueError as exc:
                raise AuthenticationError("Token contains an invalid resident_id.") from exc

        return AuthenticatedUser(
            subject=subject,
            role=role,
            full_name=payload.get("full_name"),
            provider=str(payload.get("provider") or self.provider_name),
            resident_id=resident_uuid,
        )


@lru_cache(maxsize=1)
def get_auth_provider() -> AuthProvider:
    """FastAPI dependency returning the active AuthProvider implementation."""
    return LocalAuthProvider()


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    auth_provider: AuthProvider = Depends(get_auth_provider),
) -> AuthenticatedUser:
    """Extract and verify the Bearer JWT from the Authorization header."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        return auth_provider.verify_token(credentials.credentials)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=exc.message,
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def require_roles(*allowed_roles: UserRole) -> Callable[..., AuthenticatedUser]:
    """Build a FastAPI dependency that enforces role-based access control."""
    allowed = frozenset(allowed_roles)

    def _role_guard(
        current_user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        if current_user.role not in allowed:
            allowed_list = ", ".join(sorted(role.value for role in allowed))
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied for role '{current_user.role.value}'. "
                    f"Required role(s): {allowed_list}."
                ),
            )
        return current_user

    return _role_guard


require_admin = require_roles(UserRole.ADMIN)
require_operator_or_admin = require_roles(UserRole.OPERATOR, UserRole.ADMIN)
require_resident_or_admin = require_roles(UserRole.RESIDENT, UserRole.ADMIN)
require_any_authenticated_role = require_roles(
    UserRole.RESIDENT,
    UserRole.OPERATOR,
    UserRole.ADMIN,
)


def resolve_actor_resident_id(actor: AuthenticatedUser) -> uuid.UUID:
    """Resolve the resident UUID bound to a RESIDENT JWT (via resident_id claim or UUID subject)."""
    if actor.resident_id is not None:
        return actor.resident_id
    try:
        return uuid.UUID(actor.subject)
    except ValueError as exc:
        raise AuthorizationError(
            "Resident authentication token must carry a valid resident_id claim.",
            code="RESIDENT_IDENTITY_MISSING",
        ) from exc


def _authenticate_validator_api_key(api_key: str, db: Session) -> Validator:
    """Validate X-Validator-Api-Key against validators.api_key_hash and ensure ACTIVE status."""
    cleaned = api_key.strip()
    if not cleaned:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-Validator-Api-Key credential.",
        )

    api_key_hash = hash_validator_api_key(cleaned)
    repo = ValidatorRepository(db)
    validator = repo.get_by_api_key_hash(api_key_hash)
    if (
        validator is None
        or not validator.api_key_hash
        or not verify_validator_api_key(cleaned, validator.api_key_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-Validator-Api-Key credential.",
        )

    if validator.status != ValidatorStatus.ACTIVE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Validator '{validator.device_code}' is not ACTIVE "
                f"(current status: '{validator.status.value}')."
            ),
        )

    return validator


def get_current_validator(
    api_key: str | None = Depends(validator_api_key_header),
    db: Session = Depends(get_db),
) -> Validator:
    """FastAPI dependency that authenticates a Prodata validator via X-Validator-Api-Key."""
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Validator-Api-Key header.",
        )
    return _authenticate_validator_api_key(api_key, db)


@dataclass(frozen=True)
class ValidatorOrAdminActor:
    """Authentication context for endpoints accessible by either a Validator API key or an Admin JWT."""

    validator: Validator | None = None
    user: AuthenticatedUser | None = None


def get_validator_or_admin(
    api_key: str | None = Depends(validator_api_key_header),
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    auth_provider: AuthProvider = Depends(get_auth_provider),
    db: Session = Depends(get_db),
) -> ValidatorOrAdminActor:
    """Authenticate either an ACTIVE Prodata validator (X-Validator-Api-Key) or an ADMIN user (Bearer JWT)."""
    if api_key is not None and api_key.strip():
        validator = _authenticate_validator_api_key(api_key, db)
        return ValidatorOrAdminActor(validator=validator)

    if credentials is not None and credentials.scheme.lower() == "bearer":
        try:
            user = auth_provider.verify_token(credentials.credentials)
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=exc.message,
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        if user.role != UserRole.ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied for role '{user.role.value}'. "
                    "Required: Validator API Key or ADMIN role."
                ),
            )
        return ValidatorOrAdminActor(user=user)

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing X-Validator-Api-Key or Admin Bearer credentials.",
        headers={"WWW-Authenticate": "Bearer"},
    )
