# Aladdin365 Verification POC — Technology Stack Specification

**Document Version:** 1.0  
**Date:** October 14, 2026  
**Partner / Team:** Felimity (Mr. Farhan) & Aladdin365 Engineering  
**Scope:** 2-Week Verification Proof of Concept (POC)  

---

## 1. Overview & Selection Strategy

To deliver the **Aladdin365 Verification POC** within the 2-week window (Oct 19 – Oct 30, 2026), the tech stack must satisfy three critical requirements:
1. **Speed of Integration:** Minimal boilerplate to interface rapidly with multiple vendor sandboxes (Cashfree, HyperVerge, Digio, GST APIs).
2. **DPDP Compliance & Data Sanitization:** Built-in schema validation to guarantee zero storage of raw Aadhaar numbers, biometric data, or unencrypted document images.
3. **Reproducibility & Seamless Handover:** Lightweight, industry-standard tools that the Aladdin365 core engineering team can take directly into the production ITME build without friction.

---

## 2. Core Technology Stack Matrix

| Category | Recommended Technology | Primary Justification & Role in POC |
| :--- | :--- | :--- |
| **Language & Runtime** | **Python 3.12+** *(Python 3.14.3 active)* | Fast scripting, rich ecosystem for API integrations, batch testing, and AI vision capabilities. |
| **API & Web Framework** | **FastAPI** + **Uvicorn** | High-performance asynchronous framework; generates automatic OpenAPI/Swagger docs; handles vendor callbacks/webhooks. |
| **HTTP Client** | **HTTPX** (`httpx[http2]`) | Asynchronous HTTP client for fast, non-blocking calls to vendor KYC and GSTIN APIs; native timeout and latency measurement. |
| **Data Validation & Sanitization** | **Pydantic v2** | Enforces strict schemas and zero-storage rules (auto-strips raw Aadhaar/PAN image payloads before saving). |
| **AI Vision & Document Extraction** | **Google Gemini Flash / OpenAI Vision API** | Multimodal LLMs capable of zero-shot parsing of Indian college ID cards (handles Tamil/Hindi scripts, glare, and varied layouts). |
| **String & Name Matching** | **RapidFuzz** | High-speed C++ based fuzzy matching for name variant checking (initials, transposed first/last names, spelling variations). |
| **Image Processing** | **Pillow (PIL)** | Image resizing, metadata sanitization (stripping EXIF coordinates), format standardization before sending to AI or liveness checks. |
| **Cryptographic Utilities** | **Python `hashlib` & `hmac`** | Generating one-way SHA-256 hashes of vendor references for duplicate user detection without storing raw national IDs. |
| **Test Automation & Reporting** | **Pytest** + **Pandas** + **OpenPyXL** | Automated batch testing of 50 GSTINs and 130 student ID cards; exports benchmark results and latency stats to CSV/Excel. |
| **Interactive POC Demo UI** | **Vanilla HTML5 / Modern CSS / JavaScript** | Lightweight mobile-friendly web harness served by FastAPI to test UX on low-end Android phones, iPhones, and desktop. |
| **Local Sandbox Persistence** | **SQLite** (`aiosqlite`) / **SQLAlchemy** | Lightweight local database to store mock profile records and compliant audit logs (`verified_name`, `status`, `hash`, `date`). |
| **Environment Configuration** | **Python-dotenv** | Secure management of vendor API keys, webhook secrets, and environment toggles (`SANDBOX_MODE=true`). |

---

## 3. Detailed Component Breakdown by Workstream

### 3.1. Workstream 1: India Identity (DigiLocker + Selfie + Liveness)
* **Vendor Integrations:**
  * **Cashfree Secure ID API:** REST client for DigiLocker redirect session generation, selfie capture URL, and face match.
  * **HyperVerge API:** Alternate vendor client for comparison of liveness accuracy and poor-lighting resilience.
* **Core Libraries:**
  * `httpx`: Makes asynchronous vendor requests and tracks time-to-first-byte (TTFB).
  * `pydantic`: Schema models defining the incoming webhook payloads and strictly enforcing the sanitization boundary.
  * `rapidfuzz`: Name similarity algorithm testing candidates like `"Amirtharj T K"` vs. `"Amirtharj Kumar"`.
  * `hashlib`: Generates `sha256(vendor_unique_ref + salt)` to prevent duplicate account creation across users.

### 3.2. Workstream 2: Global ID Provider (7 Focus Countries)
* **Vendor Interfaces:**
  * **Sumsub SDK / REST API:** Evaluation client for Singapore, Indonesia, Bangladesh, Thailand, Vietnam, Sri Lanka, Pakistan.
* **Desk & Analysis Tools:**
  * Jupyter / Python automated test scripts to ping provider availability endpoints and simulate response payloads.
  * Markdown & Excel matrices for country-by-country legal and regulatory compliance records.

### 3.3. Workstream 3: India GST API & Company Registries
* **Vendor Interfaces:**
  * Cashfree / Signzy / HyperVerge GSTIN verification endpoints.
  * Singapore ACRA API (via `data.gov.sg` open data API using UEN).
* **Core Libraries:**
  * `re` (Regex): Validates standard 15-character GSTIN regex `^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}$`.
  * `httpx`: Measures API response latency against the $\le 5$s target.
  * Python slice logic: Extracts PAN (`chars 3–12`) from GSTIN to cross-reference with company records.
  * `rapidfuzz`: Matches GST legal entity name with company admin verified identity name for proprietorships.

### 3.4. Workstream 4: Student ID Card AI Verification
* **Vision & Extraction Engine:**
  * Multimodal Vision API (`gemini-2.5-flash` or `gpt-4o-mini`) accessed via official client libraries.
  * Structured JSON schema enforcing fields: `student_name`, `college_name`, `roll_number`, `validity_start`, `validity_end`, `tamper_flags`, `confidence`.
* **Rules & Processing:**
  * `datetime`: Validates current timestamp falls strictly between `validity_start` and `validity_end`.
  * `rapidfuzz`: Matches extracted college name against an approved master list of textile and engineering institutes.
  * Local image cleanup pipeline: Deletes temporary card images immediately after verification (Zero Image Retention policy).

### 3.5. Automated Benchmarking & Test Harness
* **Batch Test Runners:**
  * `pytest`: Executes unit, integration, and mock attack suites.
  * `pandas`: Ingests test datasets (50 GSTINs, 100 genuine cards, 30 spoofed cards) and computes aggregate metrics (Pass Rate, False Acceptance Rate, False Rejection Rate).

---

## 4. `requirements.txt` Specification

The following dependencies will be installed in the project's virtual environment:

```text
# --- Web Framework & API Server ---
fastapi>=0.115.0
uvicorn[standard]>=0.32.0
python-multipart>=0.0.12

# --- HTTP Client & Async Networking ---
httpx[http2]>=0.27.0
requests>=2.32.0

# --- Data Validation & Settings ---
pydantic>=2.9.0
pydantic-settings>=2.5.0
python-dotenv>=1.0.1

# --- AI Vision & OCR ---
google-genai>=0.1.1
openai>=1.50.0

# --- Text & Image Processing ---
rapidfuzz>=3.9.0
pillow>=10.4.0

# --- Database & Storage (POC Sandbox) ---
sqlalchemy>=2.0.35
aiosqlite>=0.20.0

# --- Testing & Benchmarking Analytics ---
pytest>=8.3.0
pytest-asyncio>=0.24.0
pandas>=2.2.0
openpyxl>=3.1.5
tabulate>=0.9.0
```

---

## 5. Security & Privacy Architecture in the Stack

```mermaid
flowchart LR
    A["User on Aladdin365 Flow"] --> B["FastAPI Webhook / Endpoint"]
    B --> C["Vendor API (Cashfree / HyperVerge)"]
    C --> D["Raw Verification Payload (Contains Docs / Aadhaar)"]
    D --> E["Pydantic Sanitization Layer"]
    E -- "REJECTED & STRIPPED" --> F["Aadhaar No. / Raw Document Images / Biometrics"]
    E -- "CLEAN DATA ONLY" --> G["Local DB / Aladdin365 Profile"]
    G --> H["Fields: verified_name, ref_hash, status, date"]
```

1. **Zero-PII Storage Principle:** The Pydantic parser acts as an air-gap. Any fields returning raw Aadhaar digits, base64 document files, or biometric data are excluded from models before database writes.
2. **Salted Tokenization:** User identity uniqueness is verified using a cryptographic hash:
   $$\text{Identity Hash} = \text{HMAC-SHA256}(\text{Vendor Reference}, \text{Secret Salt})$$
   This prevents multiple Aladdin365 accounts for the same person without retaining plain personal identifiers.
3. **Automated Ephemeral Image Purging:** Uploaded student cards are processed in memory or written to temporary paths with automated OS-level unlinks upon completion.

---

## 6. Development & Execution Environment

* **Operating System:** Windows 11 (Development) / Linux container compatible (Handover).
* **Python Runtime:** Python 3.14.3 (Active in [`.venv/`](file:///c:/Users/Dhashyanth%20Nedumaran/DHASHY/Felamity/Digilocker_Project/.venv)).
* **Version Control:** Git repository with strict `.gitignore` rules preventing `.env` keys, test identity pictures, and `.venv/` from leaking.
* **Testing Devices:** Mobile browsers on Android (low-end and mid-range), Safari on iOS, and modern desktop browsers (Chrome/Edge/Firefox).
