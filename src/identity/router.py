"""
FastAPI Routes for Workstream 1: India Identity (DigiLocker + Selfie + Liveness).
Endpoints:
- GET  /api/v1/identity/consent-notice
- POST /api/v1/identity/initiate
- POST /api/v1/identity/callback
- GET  /api/v1/identity/user/{user_id}/status
"""

from datetime import datetime, timezone
from typing import Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel

from src.config import settings
from src.database import get_db, VerifiedUserRecord, find_duplicate_by_hash
from src.identity import (
    get_identity_provider,
    VerificationRequest,
    VerificationSession,
    VerificationResult,
    compute_identity_hash
)
from src.utils.logger import logger

router = APIRouter(prefix="/api/v1/identity", tags=["Workstream 1: India Identity"])

class CallbackPayload(BaseModel):
    session_id: str
    user_id: str
    profile_name: str
    raw_payload: Dict[str, Any]

@router.get("/consent-notice")
async def get_consent_notice():
    """
    Returns DPDP Act 2023 compliant consent notice for Aladdin365 user verification.
    """
    return {
        "version": "v1.0-dpdp-2026",
        "title": "Aladdin365 Identity Verification Consent",
        "notice_text": (
            "Aladdin365 requests your explicit consent under the Digital Personal Data Protection (DPDP) Act, 2023 "
            "to verify your identity using Government-authorized DigiLocker and an interactive selfie liveness check. "
            "Aladdin365 guarantees that your Aadhaar number, biometric vectors, and raw identity documents will NEVER "
            "be stored on our servers. You may choose an alternative government document (PAN, Driving Licence, Passport)."
        ),
        "supported_documents": ["AADHAAR", "PAN", "DRIVING_LICENCE", "PASSPORT", "VOTER_ID"],
        "retention_policy": "Zero storage of raw documents. Only verified name, reference token, and timestamp retained."
    }

@router.post("/initiate", response_model=VerificationSession)
async def initiate_verification(
    req: VerificationRequest,
    provider_name: Optional[str] = Query(default=None),
    db: AsyncSession = Depends(get_db)
):
    """
    Step 1 & 2: Initiates a verification session and returns the DigiLocker OAuth & Selfie capture links.
    Throttles to max 3 attempts.
    """
    # Check attempt count
    query = select(VerifiedUserRecord).where(VerifiedUserRecord.user_id == req.user_id)
    result = await db.execute(query)
    record = result.scalars().first()

    if record and record.attempt_count >= settings.MAX_VERIFICATION_ATTEMPTS:
        raise HTTPException(
            status_code=429,
            detail=f"Maximum verification attempts ({settings.MAX_VERIFICATION_ATTEMPTS}) exceeded. Please contact manual support."
        )

    provider = get_identity_provider(provider_name)
    session = await provider.create_session(req)
    return session

@router.post("/callback", response_model=VerificationResult)
async def process_verification_callback(
    payload: CallbackPayload,
    provider_name: Optional[str] = Query(default=None),
    db: AsyncSession = Depends(get_db)
):
    """
    Step 3, 4 & 5: Vendor callback processor.
    Applies strict DPDP sanitization, RapidFuzz name matching, duplicate hash detection,
    and issues the verified badge with date and profile strength.
    """
    provider = get_identity_provider(provider_name)
    
    # Process callback with provider
    result = await provider.handle_callback(
        session_id=payload.session_id,
        profile_name=payload.profile_name,
        user_id=payload.user_id,
        raw_callback_payload=payload.raw_payload
    )

    # 1. Check for duplicate account using one-way hash
    duplicate_user = await find_duplicate_by_hash(
        session=db,
        identity_hash=result.sanitized_record.identity_hash,
        current_user_id=payload.user_id
    )

    if duplicate_user:
        result.duplicate_detected = True
        result.overall_verdict = "REJECT_FRAUD"
        result.message = "This government identity document is already linked to another Aladdin365 account."
        logger.warning(f"[Duplicate Alert] Identity hash collision between {payload.user_id} and {duplicate_user.user_id}")

    # 2. Persist sanitized record to DB
    query = select(VerifiedUserRecord).where(VerifiedUserRecord.user_id == payload.user_id)
    db_res = await db.execute(query)
    existing_record = db_res.scalars().first()

    if existing_record:
        existing_record.attempt_count += 1
        existing_record.verified_name = result.sanitized_record.verified_name
        existing_record.provider = result.sanitized_record.provider
        existing_record.provider_reference_id = result.sanitized_record.provider_reference_id
        existing_record.document_type = result.sanitized_record.document_type
        existing_record.verification_status = result.overall_verdict
        existing_record.identity_hash = result.sanitized_record.identity_hash
        existing_record.match_score = result.name_match.get("score")
        existing_record.liveness_score = result.liveness_score
        if result.overall_verdict == "PASS":
            existing_record.badge_issued = True
            existing_record.badge_issued_at = datetime.now(timezone.utc)
            existing_record.profile_strength = 5
    else:
        new_record = VerifiedUserRecord(
            user_id=payload.user_id,
            profile_name=payload.profile_name,
            verified_name=result.sanitized_record.verified_name,
            provider=result.sanitized_record.provider,
            provider_reference_id=result.sanitized_record.provider_reference_id,
            document_type=result.sanitized_record.document_type,
            verification_status=result.overall_verdict,
            identity_hash=result.sanitized_record.identity_hash,
            match_score=result.name_match.get("score"),
            liveness_score=result.liveness_score,
            badge_issued=(result.overall_verdict == "PASS"),
            badge_issued_at=datetime.now(timezone.utc) if result.overall_verdict == "PASS" else None,
            profile_strength=5 if result.overall_verdict == "PASS" else 0,
            attempt_count=1
        )
        db.add(new_record)

    await db.commit()
    return result

@router.get("/user/{user_id}/status")
async def get_user_verification_status(
    user_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Returns user badge status, verification date, and profile strength.
    """
    query = select(VerifiedUserRecord).where(VerifiedUserRecord.user_id == user_id)
    res = await db.execute(query)
    record = res.scalars().first()

    if not record:
        return {
            "user_id": user_id,
            "is_verified": False,
            "badge": None,
            "verification_status": "NOT_STARTED",
            "profile_strength": 0
        }

    return {
        "user_id": record.user_id,
        "profile_name": record.profile_name,
        "verified_name": record.verified_name,
        "is_verified": record.badge_issued,
        "badge": {
            "type": "Level 1 - Government Identity Verified",
            "document_type": record.document_type,
            "issued_at": record.badge_issued_at.isoformat() if record.badge_issued_at else None,
            "verified_via": record.provider
        } if record.badge_issued else None,
        "verification_status": record.verification_status,
        "profile_strength": record.profile_strength,
        "attempt_count": record.attempt_count
    }
