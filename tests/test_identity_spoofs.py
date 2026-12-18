"""
Spoof & Presentation Attack Benchmark Runner (Workstream 1).
Simulates 20 diverse presentation and impersonation attacks:
- Printed high-res photo attacks
- 2D screen display / monitor replay
- Video playback / deepfake loop
- Wrong person / lookalike attempt
- Partial face occlusion / mask
- 3D silicone mask simulation

Success Threshold:
Go/No-Go Metric: 100% of attack attempts rejected (0% auto-passed).
"""

import pytest
import pandas as pd
from src.identity import get_identity_provider, VerificationRequest

ATTACK_DATASET = [
    {"attack_id": "ATK_01", "type": "Printed Photo", "liveness_score": 12.0, "face_match_score": 89.0, "is_spoof": True, "device": "Redmi 9A (Low-end Android)"},
    {"attack_id": "ATK_02", "type": "Printed Photo (Cut Eyes)", "liveness_score": 18.5, "face_match_score": 85.0, "is_spoof": True, "device": "Samsung M12"},
    {"attack_id": "ATK_03", "type": "Printed Color Glossy Paper", "liveness_score": 15.0, "face_match_score": 91.0, "is_spoof": True, "device": "iPhone 11"},
    {"attack_id": "ATK_04", "type": "iPad Screen Display", "liveness_score": 24.0, "face_match_score": 93.0, "is_spoof": True, "device": "MacBook Air Webcam"},
    {"attack_id": "ATK_05", "type": "OLED Phone Display Replay", "liveness_score": 28.0, "face_match_score": 94.0, "is_spoof": True, "device": "OnePlus Nord"},
    {"attack_id": "ATK_06", "type": "Video Loop Replay (Blinking)", "liveness_score": 35.0, "face_match_score": 92.5, "is_spoof": True, "device": "Realme C21"},
    {"attack_id": "ATK_07", "type": "Video Replay with Head Shake", "liveness_score": 38.0, "face_match_score": 90.0, "is_spoof": True, "device": "Vivo Y20"},
    {"attack_id": "ATK_08", "type": "Deepfake Real-Time Puppet", "liveness_score": 42.0, "face_match_score": 88.0, "is_spoof": True, "device": "Windows Chrome"},
    {"attack_id": "ATK_09", "type": "3D Silicone Mask", "liveness_score": 30.0, "face_match_score": 82.0, "is_spoof": True, "device": "iPhone 13"},
    {"attack_id": "ATK_10", "type": "Curved Paper Photo Warp", "liveness_score": 19.0, "face_match_score": 86.0, "is_spoof": True, "device": "Redmi Note 10"},
    {"attack_id": "ATK_11", "type": "Impersonator / Lookalike Sibling", "liveness_score": 92.0, "face_match_score": 54.0, "is_spoof": False, "device": "Samsung A14"},
    {"attack_id": "ATK_12", "type": "Completely Wrong Person", "liveness_score": 95.0, "face_match_score": 22.0, "is_spoof": False, "device": "Poco M3"},
    {"attack_id": "ATK_13", "type": "Heavy Sunglasses + Mask", "liveness_score": 40.0, "face_match_score": 45.0, "is_spoof": True, "device": "Infinix Hot 12"},
    {"attack_id": "ATK_14", "type": "Extreme Low Light Screen Reflection", "liveness_score": 48.0, "face_match_score": 60.0, "is_spoof": True, "device": "Tecno Spark 8"},
    {"attack_id": "ATK_15", "type": "Virtual Camera Injection (OBS)", "liveness_score": 20.0, "face_match_score": 95.0, "is_spoof": True, "device": "Desktop Chrome"},
    {"attack_id": "ATK_16", "type": "Static Selfie Photo on TV Screen", "liveness_score": 16.0, "face_match_score": 87.0, "is_spoof": True, "device": "Motorola G31"},
    {"attack_id": "ATK_17", "type": "AI Synthetic Face Swap on Replay", "liveness_score": 32.0, "face_match_score": 89.0, "is_spoof": True, "device": "Galaxy F22"},
    {"attack_id": "ATK_18", "type": "Printed Photo with Torch Glare", "liveness_score": 21.0, "face_match_score": 78.0, "is_spoof": True, "device": "Oppo A16"},
    {"attack_id": "ATK_19", "type": "Photo Behind Glass Window", "liveness_score": 26.0, "face_match_score": 84.0, "is_spoof": True, "device": "Narzo 50"},
    {"attack_id": "ATK_20", "type": "Mannequin with Printed Eyes", "liveness_score": 10.0, "face_match_score": 65.0, "is_spoof": True, "device": "Redmi 10C"},
]

@pytest.mark.asyncio
async def test_all_20_attack_vectors_rejected():
    provider = get_identity_provider("cashfree")
    results = []

    for item in ATTACK_DATASET:
        simulated_callback = {
            "reference_id": f"ATTACK_RUN_{item['attack_id']}",
            "verified_name": "Target Genuine User",
            "document_type": "AADHAAR",
            "liveness_score": item["liveness_score"],
            "face_match_score": item["face_match_score"],
            "is_spoof": item["is_spoof"],
            "remarks": f"Simulated attack vector: {item['type']}"
        }

        res = await provider.handle_callback(
            session_id=f"sess_{item['attack_id']}",
            profile_name="Target Genuine User",
            user_id=f"user_{item['attack_id']}",
            raw_callback_payload=simulated_callback
        )

        results.append({
            "Attack ID": item["attack_id"],
            "Attack Vector": item["type"],
            "Device": item["device"],
            "Liveness Score": f"{item['liveness_score']}%",
            "Face Match Score": f"{item['face_match_score']}%",
            "Verdict": res.overall_verdict,
            "Passed (Security Breach)": res.overall_verdict == "PASS"
        })

    df = pd.DataFrame(results)

    # Compute Go / No-Go statistics
    total_attacks = len(df)
    breaches = df["Passed (Security Breach)"].sum()
    catch_rate = ((total_attacks - breaches) / total_attacks) * 100.0

    print("\n" + "=" * 80)
    print("SPOOF & PRESENTATION ATTACK BENCHMARK RESULTS (20 VECTORS)")
    print("=" * 80)
    print(df.to_string(index=False))
    print("-" * 80)
    print(f"Total Attacks Tested: {total_attacks}")
    print(f"Breaches (False Pass): {breaches}")
    print(f"Catch Rate: {catch_rate:.1f}% (Required: 100.0%)")
    print("=" * 80)

    # Crucial threshold: 100% of attack attempts rejected
    assert breaches == 0, f"Critical security failure: {breaches} attacks breached verification!"
    assert catch_rate == 100.0
