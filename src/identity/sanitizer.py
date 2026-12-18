"""
DPDP Act & Aladdin365 Storage Boundary Sanitizer.
Ensures ZERO storage of:
- Raw Aadhaar numbers (UID / VID)
- Raw document PDFs / images
- Biometric embeddings or selfie image data

Only permissible fields are extracted and retained:
- verified_name
- provider_reference_id
- verification_status
- document_type
- verified_at
- identity_hash (one-way SHA-256 for duplicate account prevention)
"""

import re
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from pydantic import BaseModel, Field, field_validator

class SanitizedIdentityRecord(BaseModel):
    provider: str
    provider_reference_id: str
    verification_status: str  # SUCCESS, FAILED, SUSPECTED_FRAUD, MANUAL_REVIEW
    verified_name: str
    document_type: str  # AADHAAR, PAN, DRIVING_LICENCE, VOTER_ID, PASSPORT
    verified_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    identity_hash: str
    match_score: Optional[float] = None
    liveness_score: Optional[float] = None
    remarks: Optional[str] = None

    @field_validator("verified_name")
    def clean_name(cls, v: str) -> str:
        # Normalize whitespace and title case
        if not v or not v.strip():
            raise ValueError("Verified name cannot be empty")
        return re.sub(r"\s+", " ", v.strip()).title()


FORBIDDEN_KEYS = {
    "aadhaar", "aadhaar_number", "uid", "vid", "aadhaar_no",
    "image", "raw_image", "selfie_image", "document_image",
    "biometric", "face_vector", "embedding", "pdf", "file_data",
    "document_pdf", "xml_raw", "card_image"
}

AADHAAR_REGEX = re.compile(r"^[2-9]{1}[0-9]{3}[-\s]?[0-9]{4}[-\s]?[0-9]{4}$")

def sanitize_identity_payload(
    raw_payload: Dict[str, Any],
    provider: str,
    identity_hash: str,
    match_score: Optional[float] = None,
    liveness_score: Optional[float] = None
) -> SanitizedIdentityRecord:
    """
    Strips all forbidden PII, raw biometric data, and image binaries.
    Extracts only allowable compliance tokens into a SanitizedIdentityRecord.
    """
    # 1. Check for provider reference
    ref_id = str(
        raw_payload.get("reference_id")
        or raw_payload.get("verification_id")
        or raw_payload.get("transaction_id")
        or raw_payload.get("request_id")
        or "UNKNOWN_REF"
    )

    # 2. Extract verified legal name
    verified_name = (
        raw_payload.get("name")
        or raw_payload.get("verified_name")
        or raw_payload.get("full_name")
        or (raw_payload.get("data") or {}).get("name")
        or (raw_payload.get("result") or {}).get("name")
        or "UNSPECIFIED"
    )

    # 3. Extract document type
    doc_type = str(
        raw_payload.get("document_type")
        or raw_payload.get("id_type")
        or (raw_payload.get("data") or {}).get("document_type")
        or "AADHAAR"
    ).upper()

    # 4. Status mapping
    status_raw = str(
        raw_payload.get("status")
        or raw_payload.get("verification_status")
        or (raw_payload.get("result") or {}).get("status")
        or "FAILED"
    ).upper()

    if status_raw in {"VALID", "SUCCESS", "VERIFIED", "APPROVED", "COMPLETED"}:
        status = "SUCCESS"
    elif status_raw in {"SUSPECTED_FRAUD", "SPOOF_DETECTED", "FRAUD"}:
        status = "SUSPECTED_FRAUD"
    elif status_raw in {"MANUAL_REVIEW", "REVIEW_REQUIRED", "PENDING"}:
        status = "MANUAL_REVIEW"
    else:
        status = "FAILED"

    # Strict audit check: ensure verified_name does not look like an Aadhaar number
    if AADHAAR_REGEX.match(verified_name):
        raise ValueError("CRITICAL COMPLIANCE BREACH: Aadhaar number passed in name field!")

    return SanitizedIdentityRecord(
        provider=provider,
        provider_reference_id=ref_id,
        verification_status=status,
        verified_name=verified_name,
        document_type=doc_type,
        identity_hash=identity_hash,
        match_score=match_score,
        liveness_score=liveness_score,
        remarks=raw_payload.get("message") or raw_payload.get("remarks")
    )


def assert_zero_storage(record_dict: Dict[str, Any]) -> bool:
    """
    Security test utility to assert that an object contains zero forbidden PII keys
    and no 12-digit Aadhaar patterns.
    """
    for key, value in record_dict.items():
        if key.lower() in FORBIDDEN_KEYS:
            return False
        if isinstance(value, str) and AADHAAR_REGEX.match(value.replace("-", "").replace(" ", "")):
            return False
    return True
