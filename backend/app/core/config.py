from decimal import Decimal
from functools import lru_cache

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Cartão Macaé Digital API"
    app_env: str = Field(
        default="development",
        validation_alias=AliasChoices("APP_ENV", "ENVIRONMENT"),
    )
    debug: bool = False

    database_url: str = (
        "postgresql+psycopg2://macae_user:macae_dev_password@db:5432/cartao_macae"
    )
    social_fare_brl: Decimal = Decimal("1.00")

    # LGPD — CPF hashing (HMAC-SHA256) & reversible authenticated encryption (Fernet/AES)
    cpf_hash_pepper: str = "dev-cpf-hash-pepper-change-in-production-32bytes"
    # Empty in development triggers deterministic in-memory Fernet key derivation; required outside development.
    cpf_encryption_key: str = ""

    # Authentication (LocalAuthProvider JWT — replaceable by Gov.br OIDC)
    jwt_secret_key: str = "dev-jwt-secret-key-change-in-production-minimum-32-chars"
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60

    # Cryptography — Municipal ECDSA P-256 (SECP256R1 + SHA-256) & Pseudonymization
    municipal_key_id: str = "macae-p256-v1"
    municipal_private_key_pem: str = ""
    municipal_dev_key_seed: str = "dev-municipal-ecdsa-p256-seed-change-in-production"
    resident_token_pepper: str = "dev-resident-token-pepper-change-in-production"
    validator_api_key_pepper: str = "dev-validator-api-key-pepper-change-in-production"

    @property
    def is_development(self) -> bool:
        return self.app_env.strip().lower() == "development"

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
