from __future__ import annotations

import uuid

from pydantic import BaseModel, Field

from app.core.auth import UserRole


class LoginRequest(BaseModel):
    """Development/testing login payload for LocalAuthProvider."""

    identifier: str | None = Field(
        default=None,
        min_length=2,
        max_length=120,
        description="Optional actor identifier (e.g. operator login or CPF/UUID). Defaults to dev-<role>.",
        examples=["operador.casa.cartao"],
    )
    role: UserRole = Field(
        ...,
        description="Role to embed in the issued JWT.",
        examples=[UserRole.ADMIN],
    )
    full_name: str | None = Field(
        default=None,
        max_length=150,
        examples=["Administrador SIT Macae"],
    )
    resident_id: uuid.UUID | None = Field(
        default=None,
        description="Optional resident UUID claim when issuing a RESIDENT token.",
    )


class TokenResponse(BaseModel):
    """Bearer JWT response returned by POST /auth/login."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    subject: str
    role: UserRole
    provider: str
