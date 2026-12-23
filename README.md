# SentinelAI — AI-Powered Real-Time Cyber Threat Detection & Intelligence Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-SentinelAI%20Dashboard-06b6d4?style=for-the-badge&logo=render&logoColor=white)](https://real-time-threat-97y8.onrender.com)
[![API Docs](https://img.shields.io/badge/Swagger-API%20Docs-22c55e?style=for-the-badge&logo=fastapi&logoColor=white)](https://real-time-threat-97y8.onrender.com/docs)

- **Live Dashboard:** https://real-time-threat-97y8.onrender.com
- **API Docs (Swagger):** https://real-time-threat-97y8.onrender.com/docs
- **Health Check:** https://real-time-threat-97y8.onrender.com/api/health

> *(Note: Hosted on Render Free tier — first load after idle may take ~30–50 seconds to wake up.)*

A modern, full-stack **defensive cybersecurity & SOC (Security Operations Center)** platform built with **FastAPI, Scikit-learn, WebSockets, MongoDB/SQLite, React, and Chart.js**.

> **Honest Real-Time vs. Simulation Design:** SentinelAI clearly tags every event as **`LIVE`** (real host telemetry, API ingestion, uploaded file/URL/IP scans) or **`SIMULATION`** (safe RFC 5737 documentation IPs `192.0.2.x`, `198.51.100.x`, `203.0.113.x` for demos and testing).

---

## Included Modules (All 10 Core Capabilities)

| # | Module | Implementation |
|---|---|---|
| 01 | **Real-Time Monitoring** | Live WebSocket stream + host CPU/RAM/Disk/Network telemetry via `psutil` + `POST /api/events/ingest` |
| 02 | **AI Threat Detection** | Trained `RandomForestClassifier` (multi-class) + `IsolationForest` (unsupervised anomaly detection) with **Explainable AI (XAI)** feature impact |
| 03 | **Malware Detection** | Safe non-executing static file scanner: MD5/SHA-256, Shannon entropy, magic-byte mismatch, double-extension check, YARA-style rules |
| 04 | **IP Threat Analysis** | Local intel DB + historical telemetry correlation + optional live **AbuseIPDB** API (`ABUSEIPDB_API_KEY`) |
| 05 | **Intrusion Detection** | SQLi, XSS, Path Traversal, Command Injection, Scanner UA signatures + sliding-window Brute-Force, Port Scan & Flood detection + **MITRE ATT&CK** IDs |
| 06 | **Phishing Detection** | Trained `LogisticRegression` URL lexical classifier + brand lookalike & email social-engineering analyzer |
| 07 | **Risk Score Engine** | Transparent 0–100 composite score (`Low`, `Medium`, `High`, `Critical`) with signal breakdown |
| 08 | **Live Alert System** | Instant WebSocket push alerts, toast notifications, triage drawer (`open` → `investigating` → `resolved`), analyst notes, IP blocklist, optional webhook |
| 09 | **Attack Analytics** | Interactive `Chart.js` visualizations: timeline, severity donut, categories, top IPs, feature importance, MITRE coverage, ML metrics |
| 10 | **Security Reports** | Daily, Weekly, and Monthly exports in **PDF** (`ReportLab`), **CSV**, and **JSON** |

### Bonus Modern Features
- **Authentication & RBAC:** PBKDF2-HMAC-SHA256 hashing + HS256 JWT tokens (`admin@sentinel.ai` / `Admin@123`, `analyst@sentinel.ai` / `Analyst@123`).
- **AI Security Copilot:** Live telemetry-grounded SOC assistant with remediation playbooks; upgradeable via `GEMINI_API_KEY`.
- **Hybrid Storage:** Connects automatically to **MongoDB** when reachable; gracefully falls back to **SQLite** (`backend/data/sentinel.db`) for zero-setup local runs.

---

## Quick Start (Windows)

Double-click `start.bat`, or run manually:

```powershell
# Terminal 1 — Backend
cd backend
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2 — Frontend
cd frontend
npm install
npm run dev
```

- **Dashboard:** http://localhost:5173
- **Swagger API Docs:** http://127.0.0.1:8000/docs

## Live Cloud Deployment (Single URL — Render Blueprint)

This project includes [`render.yaml`](./render.yaml) so **both** the React Dashboard, FastAPI Backend, WebSockets, Health Check (`/api/health`), and Swagger Docs (`/docs`) deploy together on **one single HTTPS URL**:

1. Go to [render.com](https://render.com) → **New +** → **Blueprint**.
2. Connect this GitHub repository (`sonampandey111/real-time-threat`).
3. Render automatically detects `render.yaml` and deploys everything with SQLite fallback (or add `MONGO_URI` for MongoDB Atlas).

## Docker Compose (with MongoDB)

```bash
docker compose up --build
```

## Run Verification Tests

```bash
cd backend
python tests/test_api.py
```

## Optional Live Integrations (`.env`)
- `MONGO_URI` — MongoDB / Atlas connection string
- `ABUSEIPDB_API_KEY` — Live global IP reputation lookups
- `GEMINI_API_KEY` — Generative LLM responses inside AI Copilot
- `ALERT_WEBHOOK_URL` — Slack/Discord webhook for High/Critical `LIVE` alerts

## Disclaimer
SentinelAI is built strictly for **authorized monitoring, defensive security engineering, education, and portfolio demonstration**. Never point scanners or tests at systems you do not own or have explicit permission to monitor.
