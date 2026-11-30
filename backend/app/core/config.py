from decimal import Decimal
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Cartão Macaé Digital API"
    app_env: str = "development"
    debug: bool = False

    database_url: str = (
        "postgresql+psycopg2://macae_user:macae_dev_password@db:5432/cartao_macae"
    )
    social_fare_brl: Decimal = Decimal("1.00")

    cpf_hash_pepper: str = "dev-pepper-change-in-production"
    cpf_encryption_key: str = "dev-fernet-key-change-in-production"
    jwt_secret_key: str = "dev-jwt-secret-change-in-production"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
