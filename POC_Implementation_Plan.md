# Aladdin365 Verification POC — Implementation Plan

**Document Version:** 1.0  
**Date:** October 14, 2026  
**Partner / Lead:** Felimity (Mr. Farhan)  
**POC Owner / Decision Maker:** ATK  
**Timeline:** October 19, 2026 – October 30, 2026 (Decision Gate: November 2, 2026)  
**Target Launch:** India ITME (Build Freeze: December 4, 2026 | Event: December 6, 2026)  

---

## 1. Executive Summary & Objectives

This document establishes the step-by-step implementation plan for the **2-week technical and operational Proof of Concept (POC)** for **Aladdin365 Verification**. The POC will prove which identity, company, and student verification providers Aladdin365 should adopt, confirm exact cost models, and ensure compliance with the Verification BRD (v1.0) and India's Digital Personal Data Protection (DPDP) Act.

### Key Questions the POC Answers
1. **Cost:** Exact cost per successful verification and estimated verification cost per employer hire.
2. **Accuracy:** Verification pass rates for genuine users vs. catch rates for fraudulent/spoofed attempts.
3. **User Experience:** Flow completion rates, drop-off points, and time-to-complete on low-end mobile devices and slower networks.
4. **Coverage:** Compatibility across Indian document types (Aadhaar, PAN, DL, Voter ID, Passport) and registries across 8 focus countries.
5. **Compliance & Privacy:** Zero Aladdin365 storage of raw identity documents or Aadhaar numbers, strict retention/deletion schedules, and signed Data Processing Agreements (DPAs).

---

## 2. Scope & ITME Launch Boundary

### In-Scope Workstreams (2-Week POC)
* **Workstream 1 (Highest Priority):** India Identity — DigiLocker + Selfie + Liveness.
* **Workstream 2 (Medium Priority):** Global ID Provider — Desk and sandbox check for 7 focus countries.
* **Workstream 3 (Highest Priority):** India GSTIN API verification & Foreign Company Registries desk check.
* **Workstream 4 (Medium Priority):** Student ID Card AI-based verification prototype.
* **Workstream 5 (High Priority):** Legal & compliance checklist (parallel track owned by Aladdin365 legal counsel).

### ITME Launch Scope (Go-Live by December 4, 2026)
| Feature | For ITME Launch (Dec 4) | Post-ITME Rollout |
| :--- | :---: | :---: |
| **GSTIN Verification via API** (Legal name auto-fill, Level 2 badge, job posting gate) | **Yes** | — |
| **Company Admin Domain Email OTP** (Manual check for non-domain fallbacks) | **Yes** | — |
| **Platform Admin Interim Manual Verification** (For anchor companies) | **Yes** | Phased out when ID layer is live |
| **India Identity Layer** (DigiLocker + Selfie + Liveness through selected provider) | **Yes** *(If POC passes by Nov 2)* | Interim manual continues if delayed |
| **Individual & Company Badges with Verification Date** (Simple profile strength 5/100) | **Yes** | UX refinements & gamification |
| **Professional / Faculty / Student Domain Email OTP** | **Yes** | — |
| **Student ID Card AI Check** | **No** *(Shows "ID card uploaded")* | **Yes** |
| **Global ID & Foreign Company Registries** | **No** | **Yes** |
| **Employee Approvals, Claims, and Dispute Screens** | **No** *(Handled via support email)* | **Yes** |

---

## 3. Success Criteria (Go / No-Go Thresholds)

Each workstream must meet every defined threshold during the POC test execution to receive a "Go" recommendation at the November 2 decision gate:

| Workstream | Metric | Proposed Go Threshold |
| :--- | :--- | :--- |
| **1. India Identity** | Success rate for genuine users | $\ge 85\%$ completion on 1st or 2nd attempt |
| **1. India Identity** | User drop-off rate | $\le 20\%$ |
| **1. India Identity** | Average completion time | $\le 3$ minutes per user |
| **1. India Identity** | Fraud / Spoof detection | **100%** of attack attempts rejected (printed photo, screen replay, wrong person) |
| **1. India Identity** | Non-Aadhaar support | At least **PAN** and **Driving Licence** functional via DigiLocker |
| **1 & 3. Compliance** | Data handling & storage | Provider confirmed in writing: **No raw ID or Aadhaar storage** by Aladdin365; deletion timelines confirmed; DPA ready |
| **3. GST API** | Accuracy vs. GST Portal | **100% match** on legal name and status across test dataset |
| **3. GST API** | Response latency | $\le 5$ seconds per call under standard conditions |
| **4. Student ID AI** | Genuine card accuracy | $\ge 70\%$ auto-passed correctly; remainder flagged for manual review |
| **4. Student ID AI** | Tampered / Fake detection | $\ge 90\%$ flagged (fail or manual review); **0% auto-passed** |
| **5. Legal** | Written Legal Opinions | Written opinions received on all 4 legal topics before go-live |

---

## 4. Workstream Breakdown & Technical Requirements

### Workstream 1: India Identity (DigiLocker + Selfie + Liveness)
* **Shortlisted Providers:** Cashfree Secure ID, HyperVerge, Digio / Signzy.
* **Target Flow:**
  1. User views DPDP-compliant consent notice on Aladdin365.
  2. Redirect to DigiLocker OAuth; user signs in and selects identity document (Aadhaar, PAN, DL, Passport, Voter ID).
  3. Interactive selfie capture with active/passive liveness detection.
  4. Vendor matches selfie against DigiLocker document photo.
  5. Callback returns verification result to Aladdin365.
* **Strict Storage Boundary (DPDP Compliance):**
  * Aladdin365 stores **only**: `verified_name`, `provider_reference_id`, `verification_status`, `document_type`, `verified_at`.
  * **Zero storage** of Aadhaar number, document PDF/images, or biometric data.
* **Business Logic:**
  * Fuzzy name matching between verified name and profile name (handles initials, reordered names).
  * Duplicate account prevention using one-way hash of identity reference.
  * Throttle to max 3 attempts before redirecting to manual support route.

### Workstream 2: Global ID Provider (7 Focus Countries)
* **Countries:** Singapore (HQ), Indonesia, Bangladesh, Thailand, Vietnam, Sri Lanka, Pakistan.
* **Primary Evaluated Vendor:** Sumsub (backup: Veriff / Onfido).
* **Scope:** Desk evaluation of passport and national ID coverage, Singpass / Myinfo integration feasibility in Singapore, data sovereignty / residency laws (e.g. Indonesia PDP Law, Thailand PDPA, Vietnam decree), and pricing ($/completed check vs. monthly minimums).

### Workstream 3: GST API & Company Registries
* **India GSTIN API Flow:**
  * Input: 15-character GSTIN.
  * Extracted fields: Legal Name, Trade Name, Status (`Active`, `Cancelled`, `Suspended`), Registration Date, State Jurisdiction.
  * Derived Validation: PAN extracted from characters 3–12 matches company PAN.
  * Auto-fill legal name into company profile and lock editing; issue Level 2 verified badge; gate job posting capability.
  * **Proprietorship Validation:** Verify if GST legal name matches the verified admin's personal identity name.
* **Foreign Registries Desk Check:**
  * Singapore: ACRA registry via free open API (`data.gov.sg`) using UEN.
  * Indonesia (AHU / NIB), Bangladesh (RJSC), Thailand (DBD), Vietnam (National Portal), Sri Lanka (ROC), Pakistan (SECP/FBR).

### Workstream 4: Student ID Card AI Verification
* **Architecture:** Multimodal Vision AI API (e.g., Gemini 2.5 Flash / GPT-4o-mini vision) with structured JSON output.
* **Fields Extracted:** Student Name, Institution Name, Roll / Registration Number, Validity Period (Start & End dates).
* **Automated Decision Engine:**
  * **Pass:** Period covers current date + Student name fuzzy matches profile name + College matches Aladdin365 institution master list + No tampering detected.
  * **Manual Review:** Blurry image, minor name mismatch, unrecognized college variant, or marginal confidence score.
  * **Fail:** Expired card, obvious image tampering/editing, missing critical fields.
* **Retention Policy:**
  * Immediate deletion of images on `PASS`.
  * Retention up to 15 days on `FAIL` / `MANUAL_REVIEW`.
  * Auto-purge after 30 days if unparsed.

### Workstream 5: Legal & Compliance Track
* **Owned by Aladdin365 Legal Counsel (Running Oct 19 – Nov 13):**
  1. *Aadhaar Alternatives:* Legality of offering DigiLocker non-Aadhaar alternatives (PAN, DL) so no user is denied service.
  2. *Overseas Recruitment:* Compliance under Emigration Act, 1983 and eMigrate registration requirements.
  3. *Cross-Border Data:* Personal data transfer regulations across the 7 focus countries.
  4. *DPDP Alignment:* Notice, consent logging, rights of data principals, treating proprietor PAN/GSTIN as personal data.

---

## 5. Phased Timeline & Execution Schedule

```mermaid
gantt
    title Aladdin365 Verification POC Schedule
    dateFormat  YYYY-MM-DD
    section Phase 1: Setup & Access
    Vendor Outreach & Sandbox Access     :2026-10-14, 2026-10-18
    Dataset Preparation & Consent Forms   :2026-10-16, 2026-10-18
    section Phase 2: Integration & Build
    GSTIN API Client Integration         :2026-10-19, 2026-10-22
    India Identity (DigiLocker) Client   :2026-10-20, 2026-10-24
    Student ID AI Vision Prototype       :2026-10-22, 2026-10-25
    section Phase 3: Testing & Execution
    GSTIN 50-Record Batch Test           :2026-10-24, 2026-10-26
    Live User Testing (30 Users + Spoofs):2026-10-25, 2026-10-28
    Student ID 130-Card Benchmark        :2026-10-26, 2026-10-29
    section Phase 4: Analysis & Reporting
    Cost Modeling & Vendor Scorecard     :2026-10-28, 2026-10-30
    Global ID Desk Audit Synthesis       :2026-10-28, 2026-10-30
    Final Report & Code Handover         :2026-10-30, 2026-10-31
    section Phase 5: Decision Gate
    Executive Decision Gate with ATK     :milestone, 2026-11-02, 0d
    Production Build for ITME            :2026-11-03, 2026-12-04
```

### Detailed Schedule Breakdown

#### Phase 1: Preparation & Access (Oct 14 – Oct 18)
* Finalize vendor NDA and request sandbox API keys (Cashfree, HyperVerge, Digio, Sumsub).
* Prepare test data: 50 real GSTINs across states/entity types; 100 genuine student ID scans; 30 synthetically tampered cards.
* Secure written consent forms for 30 internal/friendly testing participants.

#### Phase 2: Core Development & Integration (Oct 19 – Oct 23)
* **GSTIN Engine:** Build verification client, latency logger, and proprietorship match module. (Target completion: Oct 22).
* **Identity Flow:** Build DigiLocker redirect handler, liveness webhook receiver, and data sanitizer (zero raw ID storage).
* **Student AI:** Implement multimodal prompt, structured parser, and rules engine.

#### Phase 3: Live Testing & Attack Simulation (Oct 24 – Oct 27)
* Run 50 GSTIN tests against live GST portal ground truth.
* Execute identity flows with 30 consenting users across devices (budget Android, iPhone, desktop browsers).
* Execute 20 simulated spoof attacks (printed photo, screen display, video replay, wrong person).
* Run batch evaluation on 130 student ID cards; benchmark pass/review/fail rates.

#### Phase 4: Scorecard, Cost Modeling & Reporting (Oct 28 – Oct 30)
* Synthesize Global ID and foreign registry desk research.
* Populate quantitative cost models:
  $$\text{Cost per success} = \frac{\text{Price per attempt} \times \text{Attempts}}{\text{Successful verifications}}$$
  $$\text{Cost per hire} = \text{Cost per success} \times \text{Unverified candidates selected per hire}$$
* Complete weighted vendor scorecard (Accuracy 25%, Cost 20%, UX 15%, Compliance 15%, Coverage 10%, Integration 10%, Support 5%).
* Package final code repository and documentation.

#### Phase 5: Decision Gate & Production Handover (Nov 1 – Nov 2)
* Formal decision review meeting with ATK & Mr. Boobalan.
* Present Primary and Backup vendor recommendations.
* Deliver ready-to-use sandbox integration code to the core development team for the ITME production build (Nov 3 – Dec 4).

---

## 6. Repository Architecture

The project codebase is organized into modular services to allow testing providers in isolation and swapping mock vs. live sandbox modes:

```text
Digilocker_Project/
├── .env.example                     # API keys & configuration template
├── .gitignore                       # Standard Python ignore rules
├── requirements.txt                 # Dependencies (fastapi, httpx, pydantic, etc.)
├── POC_Implementation_Plan.md       # This implementation plan
├── src/
│   ├── config.py                    # Environment & configuration loader
│   ├── identity/                    # Workstream 1: Identity & DigiLocker
│   │   ├── base.py                  # Abstract IdentityProvider interface
│   │   ├── cashfree_provider.py     # Cashfree Secure ID implementation
│   │   ├── hyperverge_provider.py   # HyperVerge implementation
│   │   ├── name_matcher.py          # Fuzzy & initials matching logic
│   │   └── sanitizer.py             # Strips sensitive PII / Aadhaar numbers
│   ├── company/                     # Workstream 3: GSTIN & Registries
│   │   ├── gstin_verifier.py        # GSTIN API client & status parser
│   │   ├── proprietorship.py        # Match GST legal name with admin identity
│   │   └── foreign_registries.py    # Singapore ACRA / foreign registry stubs
│   ├── student/                     # Workstream 4: Student ID AI Check
│   │   ├── vision_extractor.py      # Multimodal AI card reader
│   │   └── rules_engine.py          # Expiry, roll number, and institution checks
│   └── utils/
│       ├── logger.py                # Latency & audit logger
│       └── retention.py             # Image auto-purge and deletion scheduler
├── tests/
│   ├── test_gstin_batch.py          # Batch runner for 50 GSTINs
│   ├── test_identity_spoofs.py      # Automated & manual attack test tracker
│   └── test_student_batch.py        # Batch evaluation for 130 student cards
└── main.py                          # Fast demo API & interactive test dashboard
```

---

## 7. Deliverables Checklist for Decision Gate

- [ ] **Working Sandbox Codebase:** Clean Python repository with tested adapters for DigiLocker, GSTIN, and Student ID AI.
- [ ] **Vendor Evaluation Scorecard:** Side-by-side comparison of Cashfree, HyperVerge, and Digio/Signzy with weighted scores.
- [ ] **Empirical Test Results Report:** Data on genuine pass rates, drop-offs, latency, and spoof detection.
- [ ] **Completed Financial Cost Model:** Formulated cost per verification and cost per hire based on vendor quotes.
- [ ] **Global ID & Registry Matrix:** Desk evaluation for the 7 non-India focus countries.
- [ ] **DPDP & Data Security Audit:** Written confirmation of zero raw ID storage, data retention policies, and draft DPAs.
- [ ] **Vendor Recommendation Brief:** Clear Primary and Secondary vendor selection for the November 2 decision gate.
