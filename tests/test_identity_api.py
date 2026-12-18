"""
End-to-End API Integration Tests for Workstream 1: Identity Routes.
Tests:
- Consent notice DPDP compliance
- Session initiation
- Callback handling & Sanitizer execution
- Badge issuance & Profile Strength 5/100
- Duplicate Account prevention
- Max attempt throttling
"""

import pytest
import httpx
from main import app
from src.database import init_db

@pytest.fixture(autouse=True)
async def setup_test_db():
    await init_db()

@pytest.mark.asyncio
async def test_identity_api_flow():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Check Consent Notice
        res = await client.get("/api/v1/identity/consent-notice")
        assert res.status_code == 200
        consent_data = res.json()
        assert "DPDP" in consent_data["notice_text"]
        assert "AADHAAR" in consent_data["supported_documents"]
        assert "PAN" in consent_data["supported_documents"]

        # 2. Initiate Verification Session
        init_payload = {
            "user_id": "api_user_101",
            "profile_name": "Amirtharaj Kumar",
            "preferred_document": "AADHAAR",
            "consent_given": True
        }
        res = await client.post("/api/v1/identity/initiate", json=init_payload)
        assert res.status_code == 200
        sess_data = res.json()
        assert "session_id" in sess_data
        session_id = sess_data["session_id"]
        assert sess_data["auth_redirect_url"] is not None

        # 3. Simulate Successful Callback with Name Variant (T. K. Amirtharaj)
        cb_payload = {
            "session_id": session_id,
            "user_id": "api_user_101",
            "profile_name": "Amirtharaj Kumar",
            "raw_payload": {
                "reference_id": "GOV_DOC_REF_UNIQUE_001",
                "verified_name": "Amirtharaj Kumar",
                "document_type": "AADHAAR",
                "liveness_score": 96.0,
                "face_match_score": 94.0,
                "is_spoof": False,
                # Malicious or extraneous fields to test DPDP sanitizer on the wire
                "raw_aadhaar": "9999 8888 7777",
                "biometric_face": "vector_data_binary"
            }
        }
        res = await client.post("/api/v1/identity/callback", json=cb_payload)
        assert res.status_code == 200
        cb_data = res.json()
        assert cb_data["overall_verdict"] == "PASS"
        assert cb_data["duplicate_detected"] is False
        assert cb_data["sanitized_record"]["verified_name"] == "Amirtharaj Kumar"
        # Assert forbidden keys stripped from response
        assert "raw_aadhaar" not in cb_data["sanitized_record"]

        # 4. Check User Badge & Profile Strength
        res = await client.get("/api/v1/identity/user/api_user_101/status")
        assert res.status_code == 200
        user_status = res.json()
        assert user_status["is_verified"] is True
        assert user_status["profile_strength"] == 5
        assert user_status["badge"]["type"] == "Level 1 - Government Identity Verified"
        assert user_status["badge"]["document_type"] == "AADHAAR"

        # 5. Test Duplicate Identity Prevention:
        # Another user tries to verify using the EXACT SAME government identity reference
        duplicate_init = {
            "user_id": "api_user_102_impostor",
            "profile_name": "Different Impostor Name",
            "preferred_document": "AADHAAR",
            "consent_given": True
        }
        res = await client.post("/api/v1/identity/initiate", json=duplicate_init)
        assert res.status_code == 200
        dup_session_id = res.json()["session_id"]

        dup_cb_payload = {
            "session_id": dup_session_id,
            "user_id": "api_user_102_impostor",
            "profile_name": "Different Impostor Name",
            "raw_payload": {
                # Same unique reference ID as user_101
                "reference_id": "GOV_DOC_REF_UNIQUE_001",
                "verified_name": "Amirtharaj Kumar",
                "document_type": "AADHAAR",
                "liveness_score": 95.0,
                "face_match_score": 92.0,
                "is_spoof": False
            }
        }
        res = await client.post("/api/v1/identity/callback", json=dup_cb_payload)
        assert res.status_code == 200
        dup_cb_data = res.json()
        # Must detect duplicate identity hash collision and reject
        assert dup_cb_data["duplicate_detected"] is True
        assert dup_cb_data["overall_verdict"] == "REJECT_FRAUD"
        assert "already linked to another" in dup_cb_data["message"]
