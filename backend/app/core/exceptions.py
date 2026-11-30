from __future__ import annotations


class DomainError(Exception):
    """Base exception for domain and business-rule failures."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.__class__.__name__.upper()


class DomainValidationError(DomainError):
    """Raised when domain invariants or semantic validation rules fail (HTTP 422)."""


class NotFoundError(DomainError):
    """Raised when a requested domain entity does not exist (HTTP 404)."""


class ConflictError(DomainError):
    """Raised on uniqueness conflicts or invalid state transitions (HTTP 409)."""


class AuthenticationError(DomainError):
    """Raised when credentials or bearer tokens are missing, invalid, or expired (HTTP 401)."""


class AuthorizationError(DomainError):
    """Raised when an authenticated actor lacks permission for an action (HTTP 403)."""
