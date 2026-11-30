from __future__ import annotations

from app.core.auth import AuthProvider
from app.schemas.auth import LoginRequest, TokenResponse


class AuthService:
    """Application service wrapping the pluggable AuthProvider port."""

    def __init__(self, auth_provider: AuthProvider) -> None:
        self._auth_provider = auth_provider

    def login_dev(self, payload: LoginRequest) -> TokenResponse:
        issued = self._auth_provider.authenticate_dev(
            identifier=payload.identifier,
            role=payload.role,
            full_name=payload.full_name,
            resident_id=payload.resident_id,
        )
        return TokenResponse(
            access_token=issued.access_token,
            token_type=issued.token_type,
            expires_in=issued.expires_in,
            subject=issued.user.subject,
            role=issued.user.role,
            provider=issued.user.provider,
        )
