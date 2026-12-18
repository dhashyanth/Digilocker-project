"""
Unit & Integration Tests for Workstream 1: India Identity (DigiLocker + Selfie + Liveness).
Validates:
1. DPDP Compliance & Zero Storage Boundary
2. Name Matching Engine across Indian naming variations
3. Duplicate user prevention via one-way SHA-256 hash
4. Spoof / Presentation Attack Rejection (100% threshold)
5. Provider adapters (Cashfree & HyperVerge)
"""

import pytest
from src.identity import (
    get_identity_provider,
    VerificationRequest,
    name_matcher,
    assert_zero_storage,
    compute_identity_hash,
    sanitize_identity_payload
)

# -------------------------------------------------------------
# 1. DPDP Compliance & Zero Storage Tests
# -------------------------------------------------------------

def test_dpdp_sanitizer_strips_sensitive_data():
    raw_vendor_payload = {
        "reference_id": "VEND_123456",
        "name": "Amirtharaj T K",
        "document_type": "AADHAAR",
        "status": "SUCCESS",
        # Sensitive items that MUST NOT be retained
        "aadhaar_number": "5482 1234 5678",
        "raw_image": "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD...",
        "selfie_image": "data:image/jpeg;base64,/9j/4AAQSkZJRg...",
        "biometric": {"face_vector": [0.12, -0.45, 0.89]},
        "pdf": "https://vendor.storage/raw/aadhaar.pdf"
    }

    identity_hash = compute_identity_hash("VEND_123456")
    sanitized = sanitize_identity_payload(
        raw_payload=raw_vendor_payload,
        provider="Cashfree Secure ID",
        identity_hash=identity_hash,
        match_score=95.0,
        liveness_score=92.5
    )

    sanitized_dict = sanitized.model_dump()

    # Verify permissible fields exist
    assert sanitized.verified_name == "Amirtharaj T K"
    assert sanitized.provider_reference_id == "VEND_123456"
    assert sanitized.verification_status == "SUCCESS"
    assert sanitized.document_type == "AADHAAR"
    assert sanitized.identity_hash == identity_hash

    # Strictly assert zero storage of forbidden fields
    assert assert_zero_storage(sanitized_dict) is True
    assert "aadhaar_number" not in sanitized_dict
    assert "raw_image" not in sanitized_dict
    assert "selfie_image" not in sanitized_dict
    assert "biometric" not in sanitized_dict
    assert "pdf" not in sanitized_dict

def test_dpdp_rejects_aadhaar_in_name_field():
    raw_corrupt_payload = {
        "reference_id": "VEND_999",
        "name": "5482 1234 5678",  # Aadhaar passed where name was expected
        "document_type": "AADHAAR",
        "status": "SUCCESS"
    }
    with pytest.raises(ValueError, match="CRITICAL COMPLIANCE BREACH"):
        sanitize_identity_payload(
            raw_payload=raw_corrupt_payload,
            provider="Cashfree Secure ID",
            identity_hash="test_hash"
        )


# -------------------------------------------------------------
# 2. Name Matching Engine Tests (Indian naming edge-cases)
# -------------------------------------------------------------

@pytest.mark.parametrize("profile_name, verified_name, expected_decision", [
    # Exact Match
    ("Amirtharaj Kumar", "Amirtharaj Kumar", "MATCH"),
    # Inverted Order (First/Last swapped)
    ("Dhashyanth Nedumaran", "Nedumaran Dhashyanth", "MATCH"),
    # Initials expansion / contraction
    ("Amirtharaj T K", "T. K. Amirtharaj", "MATCH"),
    # Titles & Honorifics stripping
    ("Dr. Amirtharaj Kumar", "Amirtharaj Kumar", "MATCH"),
    ("Mr. Rajesh Sharma", "Rajesh Sharma", "MATCH"),
    # Minor spelling variation (South Indian phonetic variants)
    ("Senthil Murugan", "Sentil Murugan", "MATCH"),
    # Unrelated person (Immediate Mismatch)
    ("Amirtharaj Kumar", "Suresh Patel", "MISMATCH"),
    ("Dhashyanth Nedumaran", "Vikram Rathore", "MISMATCH"),
])
def test_name_matching_scenarios(profile_name, verified_name, expected_decision):
    res = name_matcher.match(profile_name, verified_name)
    assert res["decision"] == expected_decision, (
        f"Failed for '{profile_name}' vs '{verified_name}': got {res['decision']} ({res['score']}%)"
    )


# -------------------------------------------------------------
# 3. Duplicate Prevention (One-Way Hash)
# -------------------------------------------------------------

def test_duplicate_prevention_hash():
    doc_ref_1 = "AADHAAR_REF_987654321"
    doc_ref_2 = "AADHAAR_REF_987654321"
    doc_ref_3 = "AADHAAR_REF_123456789"

    hash_1 = compute_identity_hash(doc_ref_1)
    hash_2 = compute_identity_hash(doc_ref_2)
    hash_3 = compute_identity_hash(doc_ref_3)

    # Deterministic matching
    assert hash_1 == hash_2
    # Non-colliding for different IDs
    assert hash_1 != hash_3
    # 64-character SHA-256 hex string
    assert len(hash_1) == 64
    # Cannot be reversed or expose original string
    assert doc_ref_1 not in hash_1


# -------------------------------------------------------------
# 4. Presentation Attack & Spoof Rejection (100% threshold)
# -------------------------------------------------------------

@pytest.mark.asyncio
async def test_spoof_attack_is_rejected():
    provider = get_identity_provider("cashfree")
    spoof_payload = {
        "reference_id": "ATTACK_REF_001",
        "verified_name": "Amirtharaj Kumar",
        "document_type": "AADHAAR",
        "liveness_score": 25.0,  # Fails passive/active liveness
        "face_match_score": 88.0,
        "is_spoof": True,  # Presentation attack detected (screen replay / printed photo)
        "remarks": "Replay attack detected on mobile browser"
    }

    result = await provider.handle_callback(
        session_id="sess_attack_01",
        profile_name="Amirtharaj Kumar",
        user_id="user_attacker_01",
        raw_callback_payload=spoof_payload
    )

    assert result.overall_verdict == "REJECT_FRAUD"
    assert "Spoofing or presentation attack detected" in result.message


@pytest.mark.asyncio
async def test_low_liveness_score_rejected():
    provider = get_identity_provider("hyperverge")
    low_liveness_payload = {
        "result": {
            "transactionId": "HV_LOW_LIVE_01",
            "name": "Amirtharaj Kumar",
            "documentType": "AADHAAR",
            "liveness_score": 45.0,  # Below 70% threshold
            "face_match_score": 85.0,
            "is_spoof": False
        }
    }

    result = await provider.handle_callback(
        session_id="sess_low_live",
        profile_name="Amirtharaj Kumar",
        user_id="user_low_live",
        raw_callback_payload=low_liveness_payload
    )

    assert result.overall_verdict == "REJECT_FRAUD"
    assert "Liveness check failed" in result.message


# -------------------------------------------------------------
# 5. End-to-End Provider Flow (Session + Verified Callback)
# -------------------------------------------------------------

@pytest.mark.asyncio
async def test_cashfree_successful_verification_flow():
    provider = get_identity_provider("cashfree")
    req = VerificationRequest(
        user_id="user_atk_001",
        profile_name="Amirtharaj T K",
        preferred_document="AADHAAR",
        consent_given=True
    )

    # 1. Session creation
    session = await provider.create_session(req)
    assert session.session_id.startswith("sess_")
    assert "mock-digilocker" in session.auth_redirect_url or "cashfree.com" in session.auth_redirect_url

    # 2. Callback handling
    valid_callback = {
        "reference_id": "CF_GENUINE_999",
        "verified_name": "T. K. Amirtharaj",
        "document_type": "AADHAAR",
        "liveness_score": 96.5,
        "face_match_score": 93.0,
        "is_spoof": False
    }

    result = await provider.handle_callback(
        session_id=session.session_id,
        profile_name=req.profile_name,
        user_id=req.user_id,
        raw_callback_payload=valid_callback
    )

    assert result.overall_verdict == "PASS"
    assert result.sanitized_record.verification_status == "SUCCESS"
    assert result.sanitized_record.verified_name == "T. K. Amirtharaj"
    assert result.name_match["decision"] == "MATCH"
    assert result.latency_ms >= 0


@pytest.mark.asyncio
async def test_hyperverge_successful_verification_flow():
    provider = get_identity_provider("hyperverge")
    req = VerificationRequest(
        user_id="user_atk_002",
        profile_name="Dhashyanth Nedumaran",
        preferred_document="PAN",
        consent_given=True
    )

    session = await provider.create_session(req)
    assert session.session_id.startswith("sess_")

    valid_callback = {
        "result": {
            "transactionId": "HV_GENUINE_888",
            "fullName": "Nedumaran Dhashyanth",
            "documentType": "PAN",
            "liveness_score": 98.0,
            "face_match_score": 95.0,
            "is_spoof": False
        }
    }

    result = await provider.handle_callback(
        session_id=session.session_id,
        profile_name=req.profile_name,
        user_id=req.user_id,
        raw_callback_payload=valid_callback
    )

    assert result.overall_verdict == "PASS"
    assert result.sanitized_record.document_type == "PAN"
    assert result.name_match["decision"] == "MATCH"
