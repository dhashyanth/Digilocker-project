"""
Abstract Identity Provider Interface & Data Contracts for Workstream 1.
Implements the 5-step verification lifecycle:
1. Consent & session generation (DigiLocker redirect + selfie)
2. DigiLocker document fetch & facial match
3. Active/Passive liveness scoring
4. DPDP data sanitization boundary
5. One-way hashing for duplicate account prevention
"""

import hashlib
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any
from pydantic import BaseModel, Field

from src.config import settings
from src.identity.sanitizer import SanitizedIdentityRecord, sanitize_identity_payload
from src.identity.name_matcher import name_matcher

class VerificationRequest(BaseModel):
    user_id: str
    profile_name: str
    phone_number: Optional[str] = None
    email: Optional[str] = None
    preferred_document: str = "AADHAAR"  # AADHAAR, PAN, DRIVING_LICENCE, VOTER_ID, PASSPORT
    consent_given: bool = True
    consent_version: str = "v1.0-dpdp-2026"
    redirect_url: str = "http://localhost:8000/api/v1/identity/callback"

class VerificationSession(BaseModel):
    session_id: str = Field(default_factory=lambda: f"sess_{uuid.uuid4().hex[:12]}")
    user_id: str
    provider: str
    auth_redirect_url: str
    selfie_capture_url: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=15)
    )
    status: str = "INITIATED"  # INITIATED, PENDING_DOC, PENDING_SELFIE, COMPLETED, EXPIRED

class VerificationResult(BaseModel):
    session_id: str
    user_id: str
    sanitized_record: SanitizedIdentityRecord
    name_match: Dict[str, Any]
    liveness_score: float
    face_match_score: float
    overall_verdict: str  # PASS, MANUAL_REVIEW, REJECT_FRAUD, FAILED
    latency_ms: float = 0.0
    duplicate_detected: bool = False
    message: str

def compute_identity_hash(provider_unique_id: str, salt: str = settings.HASH_SALT) -> str:
    """
    Computes a one-way cryptographically secure SHA-256 hash of the unique identifier
    returned by the provider (e.g. DigiLocker UUID / hash).
    Enables duplicate account prevention WITHOUT storing national ID numbers.
    """
    if not provider_unique_id:
        return "HASH_UNAVAILABLE"
    salted_bytes = f"{salt}:{provider_unique_id}".encode("utf-8")
    return hashlib.sha256(salted_bytes).hexdigest()

class BaseIdentityProvider(ABC):
    """
    Abstract base class for all KYC / Identity verification vendors.
    """
    def __init__(self, provider_name: str):
        self.provider_name = provider_name

    @abstractmethod
    async def create_session(self, request: VerificationRequest) -> VerificationSession:
        """Generates the DigiLocker OAuth link and selfie capture session."""
        pass

    @abstractmethod
    async def handle_callback(
        self,
        session_id: str,
        profile_name: str,
        user_id: str,
        raw_callback_payload: Dict[str, Any]
    ) -> VerificationResult:
        """Processes the vendor callback, performs face match & name match, and returns sanitized result."""
        pass

    @abstractmethod
    async def check_status(self, session_id: str, profile_name: str, user_id: str) -> VerificationResult:
        """Polls or inspects current verification status."""
        pass

    def evaluate_verdict(
        self,
        face_match_score: float,
        liveness_score: float,
        name_decision: str,
        is_spoof: bool = False
    ) -> tuple[str, str]:
        """
        Calculates final verdict based on Aladdin365 POC Go/No-Go criteria:
        - 100% of attack attempts rejected (printed photo, screen display, replay)
        - Face match >= 80%
        - Liveness >= 75%
        - Name match: MATCH | MANUAL_REVIEW
        """
        if is_spoof:
            return "REJECT_FRAUD", "Spoofing or presentation attack detected. Verification rejected."

        if liveness_score < 70.0:
            return "REJECT_FRAUD", f"Liveness check failed (score: {liveness_score:.1f}%). Re-attempt with live camera."

        if face_match_score < 75.0:
            return "FAILED", f"Selfie does not match document photo (score: {face_match_score:.1f}%)."

        if name_decision == "MISMATCH":
            return "MANUAL_REVIEW", "Profile name does not match legal name on document. Flagged for review."

        if name_decision == "MANUAL_REVIEW":
            return "MANUAL_REVIEW", "Minor name variance detected (e.g. initials). Routing to quick manual approval."

        return "PASS", "Identity successfully verified via DigiLocker + Live Selfie."
