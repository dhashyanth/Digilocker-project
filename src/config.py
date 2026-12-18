from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
from typing import Optional
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # General App Config
    APP_NAME: str = "Aladdin365 Verification POC"
    APP_ENV: str = "development"
    DEBUG: bool = True
    PORT: int = 8000
    HOST: str = "127.0.0.1"

    # DPDP / Storage Guardrails
    ENABLE_DPDP_ZERO_STORAGE: bool = True
    HASH_SALT: str = "aladdin365-secure-salt-2026"

    # Workstream 1: India Identity (Cashfree & HyperVerge)
    IDENTITY_PROVIDER_DEFAULT: str = "cashfree"  # cashfree | hyperverge | mock
    CASHFREE_APP_ID: Optional[str] = Field(default=None, alias="CASHFREE_APP_ID")
    CASHFREE_SECRET_KEY: Optional[str] = Field(default=None, alias="CASHFREE_SECRET_KEY")
    CASHFREE_BASE_URL: str = "https://sandbox.cashfree.com/verification"
    
    HYPERVERGE_APP_ID: Optional[str] = Field(default=None, alias="HYPERVERGE_APP_ID")
    HYPERVERGE_APP_KEY: Optional[str] = Field(default=None, alias="HYPERVERGE_APP_KEY")
    HYPERVERGE_BASE_URL: str = "https://ind-docs.hyperverge.co/v2"

    # Name Match Thresholds (RapidFuzz)
    NAME_MATCH_PASS_THRESHOLD: float = 85.0
    NAME_MATCH_REVIEW_THRESHOLD: float = 70.0

    # Max Verification Attempts before throttle
    MAX_VERIFICATION_ATTEMPTS: int = 3

    # SQLite Database URI for POC Audit records (only compliant tokens stored)
    DATABASE_URL: str = f"sqlite+aiosqlite:///{BASE_DIR / 'poc_verification.db'}"

settings = Settings()
