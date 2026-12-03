# CyberShield AI

> **"See Threats. Understand Risks. Stay Protected."**

CyberShield AI is an integrated defensive cybersecurity threat intelligence and investigation platform featuring a cyberpunk 3D glassmorphism SOC interface and the **Explainable Threat Intelligence Engine (ETIE)**.

Unlike black-box scanners that only output "safe" or "malicious", CyberShield AI deterministically explains **what was detected**, **why it is suspicious**, **how each indicator contributed to the 0–100 heuristic risk score**, **which intelligence sources were consulted**, **evidence freshness/availability**, and **what defensive steps to take next**.

---

## System Architecture

```mermaid
flowchart LR
    UI["React + Vite + Tailwind + Three.js SOC UI"] -->|HTTPS REST + JWT| API["FastAPI Backend"]
    UI -->|WebSocket /ws/threats| WS["Real-Time Monitoring Manager"]
    API --> DET["Scanners: URL, IP, Safe File"]
    API --> INTEL["Intel Adapters: VirusTotal, AbuseIPDB, URLhaus"]
    DET --> ETIE["Explainable Threat Intelligence Engine (ETIE-v1.2.0)"]
    INTEL --> ETIE
    ETIE --> DB[(PostgreSQL / SQLAlchemy)]
    API --> ML["scikit-learn Isolation Forest Anomaly Service"]
    API --> INV["Investigation Graph, MITRE ATT&CK, Forensics UTC Timeline"]
    API --> COP["Advisory AI Security Copilot"]
    API --> REP["ReportLab PDF & CSV Generator"]
```

---

## Core Capabilities

1. **Explainable Threat Intelligence Engine (ETIE)**:
   - Deterministic, rule-versioned (`ETIE-v1.2.0`) 0–100 heuristic risk scoring (explicitly separated from statistical probability of compromise).
   - Automatic indicator deduplication so duplicate findings never inflate risk scores.
   - Evidence transparency separating **verified intelligence**, **heuristics/structural observations**, **inferred relationships**, and **unavailable evidence**.
   - 7-part structured explanation + optional non-authoritative LLM phrasing that never alters risk scores or fabricates evidence.
2. **Core Detection Engines**:
   - **URL Phishing Detection Engine**: Inspects length, HTTP vs HTTPS, IP literals, `@`/double-slash obfuscation, URL shorteners, subdomain depth, brand impersonation, high-abuse TLDs, IDN/punycode homographs, and includes SSRF/private-IP enrichment guards. Never browses or executes target URLs.
   - **IPv4 & IPv6 Analyzer**: Validates syntax, classifies public vs private/loopback/reserved/documentation scopes, integrates AbuseIPDB/VirusTotal when configured, and never fabricates geolocation or ASN data.
   - **Safe File Scanner**: Streams uploads into random UUID filenames inside a private non-public directory (`UPLOAD_DIR`), computes SHA-256/SHA-1/MD5, inspects magic bytes and Shannon entropy, never executes files or exposes file contents, and deletes temporary files immediately after scanning.
3. **Threat Intelligence Provider Adapters**:
   - Modular integrations for **VirusTotal**, **AbuseIPDB**, and **URLhaus** with 15-minute TTL caching, rate-limit handling, lookup timestamps, and full local fallback when API keys are absent.
4. **Investigation & Forensics**:
   - **Threat Investigation Graph**: Interactive SVG pan/zoom graph distinguishing `directly_observed`, `intelligence_source`, and `inferred` edges with explicit evidence descriptions.
   - **MITRE ATT&CK Explorer**: Evidence-gated mapping (`T1566.002`, `T1036`, `T1059`, `T1027`, `T1105`, `T1071`) referencing MITRE ATT&CK Enterprise v16.1.
   - **Digital Forensics Timeline**: Immutable UTC-stored chronological audit trail displayed in the analyst's local timezone.
5. **AI, ML & Monitoring**:
   - **Real-Time Threat Monitoring**: FastAPI WebSocket stream (`/ws/threats`), alert acknowledgement, and explicitly labeled simulated demo event generator.
   - **ML Anomaly Detection**: `scikit-learn` Isolation Forest with documented synthetic SOC telemetry benchmark (`Precision/Recall/F1`), per-record z-deviation explanations, and graceful insufficient-data handling (`< 10` records).
   - **Security Posture Score**: Measurable score traceable to authentication, configuration, scan findings, and monitoring hygiene.
   - **AI Security Copilot**: Strictly advisory assistant grounded in backend ETIE telemetry, with deterministic fallback when no LLM API key is configured.
6. **3D Global Threat Intelligence Globe**:
   - Interactive Three.js / React Three Fiber / Drei 3D Earth with neon grid, arcs, and strict distinction between source-reported country centroids and labeled simulated demo markers.
7. **PDF & CSV Reporting**:
   - Audit-ready ReportLab PDF and CSV exports with ETIE breakdowns, intelligence provenance, MITRE mappings, and investigation relationships.

---

## Local Development Setup

### Prerequisites
- Python 3.11+ (tested on Python 3.13.5)
- Node.js 20+ and npm (tested on Node v24.18.0)
- PostgreSQL 15+ (optional for quick local dev; SQLite fallback is enabled by default in `.env.example`)

### 1. Backend Setup
```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
copy .env.example .env   # or cp .env.example .env
uvicorn app.main:app --reload --port 8000
```
Backend API docs are available at `http://127.0.0.1:8000/api/docs`.
The backend loads `backend/.env` and resolves relative SQLite, upload, and report paths from `backend/`, so the same local data is used regardless of the shell's starting directory.

To run with PostgreSQL locally via Docker:
```bash
docker compose up -d postgres
# Set DATABASE_URL=postgresql+psycopg2://cybershield:cybershield_dev_password@localhost:5432/cybershield_db in backend/.env
cd backend && alembic upgrade head
```

### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser. Vite proxies `/api` and `/ws` requests directly to `http://127.0.0.1:8000`.

---

## Running Automated Tests

### Backend (Pytest)
```bash
cd backend
.venv\Scripts\pytest.exe -v
```
Covers authentication, cross-user authorization isolation, URL/SSRF validation, IPv4/IPv6 checks, file upload security & cleanup, ETIE deduplication, threat intel fallback & 429 rate-limit handling, Isolation Forest anomaly detection, MITRE evidence gating, investigation graphs, forensics timeline, copilot safety, and PDF/CSV reports.

### Frontend (Vitest + React Testing Library)
```bash
cd frontend
npm test
npm run build
```

---

## API Endpoint Summary
- `GET /api/health` — Service health, database dialect, and backend integration status
- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`
- `GET /api/dashboard/stats`, `GET /api/dashboard/activity`
- `POST /api/scan/url`, `POST /api/scan/ip`, `POST /api/scan/file`
- `GET /api/scan/{id}/explanation`, `GET /api/scan/{id}/indicators`
- `GET /api/threat-events`, `PATCH /api/threat-events/{id}/acknowledge`, `POST /api/threat-events/simulate`, `WS /ws/threats`
- `GET /api/mitre/techniques`, `GET /api/mitre/mappings`
- `POST /api/investigations`, `GET /api/investigations`, `GET /api/investigations/{id}`, `POST /api/investigations/{id}/attach-scan`, `GET /api/investigations/{id}/graph`
- `GET /api/forensics/timeline`, `GET /api/forensics/timeline/{id}`
- `POST /api/anomaly/analyze`, `GET /api/anomaly/results`
- `GET /api/posture/score`, `GET /api/posture/history`, `GET /api/posture/recommendations`
- `GET /api/threats`, `GET /api/threats/globe`, `GET /api/threats/{id}`
- `GET /api/history`, `GET /api/history/{id}`, `DELETE /api/history/{id}`
- `GET /api/reports`, `POST /api/reports/generate`, `GET /api/reports/{id}/download`
- `POST /api/assistant/chat`, `GET /api/assistant/conversations`, `GET /api/assistant/conversations/{id}`

---

## Deployment
- **Frontend (Vercel)**: Root directory `frontend/`, build command `npm run build`, output directory `dist/`, set `VITE_API_BASE_URL` and `VITE_WS_BASE_URL` to your Render backend URL. `frontend/vercel.json` handles SPA routing.
- **Backend & PostgreSQL (Render)**: Use the included `render.yaml` Blueprint to deploy the FastAPI service + Managed PostgreSQL instance and configure optional threat intelligence keys (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `URLHAUS_API_KEY`) and `LLM_API_KEY` securely as backend environment variables.

---

## License
MIT License — see [LICENSE](LICENSE).
