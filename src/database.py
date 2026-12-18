"""
Local Database Layer for Aladdin365 Verification POC.
Uses SQLAlchemy + aiosqlite for asynchronous local storage.
STRICT DPDP RULE: Stores only sanitized verification tokens and one-way hashes.
Zero storage of Aadhaar numbers, biometric vectors, or ID images.
"""

from datetime import datetime, timezone
from typing import AsyncGenerator, Optional
from sqlalchemy import Column, String, Integer, Float, DateTime, Boolean, select
from sqlalchemy.orm import declarative_base
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from src.config import settings
from src.utils.logger import logger

Base = declarative_base()

class VerifiedUserRecord(Base):
    __tablename__ = "verified_users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(64), unique=True, index=True, nullable=False)
    profile_name = Column(String(255), nullable=False)
    verified_name = Column(String(255), nullable=False)
    provider = Column(String(64), nullable=False)
    provider_reference_id = Column(String(128), nullable=False)
    document_type = Column(String(32), nullable=False)
    verification_status = Column(String(32), nullable=False)  # SUCCESS, FAILED, MANUAL_REVIEW
    
    # One-way SHA-256 hash to prevent duplicate accounts without storing raw ID
    identity_hash = Column(String(64), index=True, nullable=False)
    
    # Profile & Scoring
    match_score = Column(Float, nullable=True)
    liveness_score = Column(Float, nullable=True)
    badge_issued = Column(Boolean, default=False)
    badge_issued_at = Column(DateTime, nullable=True)
    profile_strength = Column(Integer, default=5)  # 5/100 profile strength badge
    
    # Throttle tracking (max 3 attempts)
    attempt_count = Column(Integer, default=1)
    
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    verified_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

engine = create_async_engine(settings.DATABASE_URL, echo=False)
async_session = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("[Database] Initialized local verification database tables.")

async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with async_session() as session:
        yield session

async def find_duplicate_by_hash(session: AsyncSession, identity_hash: str, current_user_id: str) -> Optional[VerifiedUserRecord]:
    """Checks if another account already used this same government identity."""
    query = select(VerifiedUserRecord).where(
        VerifiedUserRecord.identity_hash == identity_hash,
        VerifiedUserRecord.user_id != current_user_id,
        VerifiedUserRecord.verification_status.in_(["SUCCESS", "PASS"])
    )
    result = await session.execute(query)
    return result.scalars().first()
