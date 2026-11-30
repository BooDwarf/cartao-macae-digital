from __future__ import annotations

from fastapi import APIRouter, Depends, status

from app.core.auth import AuthProvider, get_auth_provider
from app.schemas.auth import LoginRequest, TokenResponse
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Issue development JWT (ADMIN, OPERATOR, or RESIDENT)",
)
def login(
    payload: LoginRequest,
    auth_provider: AuthProvider = Depends(get_auth_provider),
) -> TokenResponse:
    service = AuthService(auth_provider)
    return service.login_dev(payload)
