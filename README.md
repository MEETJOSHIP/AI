# AegisAI — Enterprise Operations Copilot

> Unified security & infrastructure command center: SOC, NOC, CloudOps, DevSecOps, incidents and an ops copilot in one app.

---

## 🖥️ Overview

AegisAI is a concept for a unified enterprise operations platform — bringing SOC, NOC, CloudOps, DevSecOps, and AI-driven insights into a single command center, inspired by tools like Microsoft Defender, Splunk, CrowdStrike, and Datadog.

This repository contains the full working prototype: a FastAPI backend with JWT auth and role-based access, a PostgreSQL-backed incident workflow, and a React frontend with a page for each of the platform's ten modules.

## ⚠️ Project Status

This is a **hackathon prototype**, not a production system.


| Area                                            | Data                                                   |
| ----------------------------------------------- | ------------------------------------------------------ |
| Auth, roles, user management                    | ✅ Real (database)                                      |
| Incidents (create / assign / triage / delete)   | ✅ Real (database)                                      |
| Analytics & Reports: incident figures           | ✅ Real (computed from the database)                    |
| AI Copilot: incident answers                    | ✅ Real (rule-based over the database, no external LLM) |
| SOC, NOC, CloudOps, DevSecOps, Digital Twin     | 🎭 Simulated by the backend                             |
| Dashboard KPIs, alerts, traffic; alert analytics | 🎭 Simulated by the backend                             |
| Attack Simulator                                | 🎭 Simulated runs; can open real incidents              |

Every simulated panel carries a **Simulated** badge; every database-backed panel carries **Live DB**. No real infrastructure, cloud account or security tool is connected. The simulator (`backend/simulation.py`) is the single place to swap in real integrations later.

## ✨ Modules

| Page | What it does |
| --- | --- |
| **Command Center** | KPI cards, animated threat globe, live alert feed, incidents by severity, recommendations, 24h traffic, links to every module |
| **Incidents** | Create incidents; change status, severity and assignee inline; filter; expand for details; delete (admin/manager) |
| **SOC** | Alert queue with MITRE ATT&CK technique IDs, detections by tactic, top techniques, top attack sources |
| **NOC** | Device inventory with status/CPU/latency/loss, WAN link utilisation, bandwidth chart |
| **CloudOps** | AWS/Azure/GCP inventory and spend, spend by service, compliance scores, posture findings |
| **DevSecOps** | Per-repo vulnerabilities and exposed secrets, CI pipeline runs, container image scan results |
| **AI Copilot** | Chat that answers ops questions ("open critical incidents?", "which devices are down?") from live incidents and module data |
| **Digital Twin** | Interactive topology map by network zone; click a node to see its status and links |
| **Analytics** | 14-day incident trend by severity, status breakdown, MTTR, alert volume vs. false positives |
| **Reports** | Executive, security and compliance reports; export CSV / JSON or print to PDF |
| **Attack Simulator** | Run phishing, ransomware, brute-force or exfiltration kill chains; see what was detected/blocked; optionally open an incident |
| **User Management** | Admins change user roles (the last admin cannot be demoted) |

## 🛠️ Tech Stack

**Frontend**

- React 19 + React Router 7
- Vite
- Tailwind CSS v4
- Recharts
- Lucide React (icons)

**Backend**

- FastAPI
- SQLAlchemy 2 + PostgreSQL 16 (via Docker Compose)
- JWT authentication (PyJWT + bcrypt), role checks, rate-limited auth endpoints (slowapi)



## 🚀 Getting Started



### Prerequisites

- Node.js 18+ and npm
- Python 3.12
- Docker Desktop (for PostgreSQL)

### 1. Database

```bash
docker compose up -d db
```

### 2. Backend (run from the repository root)

```bash
python -m venv venv
venv\Scripts\activate          # macOS/Linux: source venv/bin/activate
pip install -r backend/requirements.txt
copy backend\.env.example backend\.env   # macOS/Linux: cp backend/.env.example backend/.env
# then edit backend/.env and set JWT_SECRET_KEY to a long random string
uvicorn backend.main:app --reload
```

The API runs at http://localhost:8000. Interactive docs: http://localhost:8000/docs

### 3. Frontend

```bash
cd aegis-dashboard
npm install
npm run dev
```

Open http://localhost:5173, create an account, and sign in.

### 4. Make yourself an admin

New accounts always get the `soc_analyst` role. Promote your account once from the repository root:

```bash
python -m backend.manage make-admin you@company.com
```

Sign out and back in; **User Management** appears in the sidebar, where you can assign roles to everyone else.

### Running the tests

```bash
pip install -r backend/requirements-dev.txt
python -m pytest backend/tests -q        # uses a throwaway SQLite DB; no Docker needed
cd aegis-dashboard && npm run lint && npm run build
```

### Build for production

```bash
cd aegis-dashboard
npm run build
npm run preview
```

### API overview

All endpoints except register, login and health require a `Bearer` token.

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/api/auth/register` | public, 5/min; role is always `soc_analyst` |
| POST | `/api/auth/login` | public, 5/min; OAuth2 form (`username` = email) |
| GET | `/api/auth/me` | current user |
| GET | `/api/users/` | all users (assignee picker) |
| PATCH | `/api/users/{id}/role` | **admin only** |
| GET / POST | `/api/incidents/` | list (filter `?status=&severity=`) / create |
| GET | `/api/incidents/summary` | counts by severity |
| PATCH | `/api/incidents/{id}` | update fields |
| DELETE | `/api/incidents/{id}` | **admin or manager** |
| GET | `/api/dashboard/overview` | simulated |
| GET | `/api/soc/overview`, `/api/noc/overview`, `/api/cloud/overview`, `/api/devsecops/overview`, `/api/twin/topology` | simulated |
| GET | `/api/analytics/overview` | incident stats from DB + simulated alert volume |
| GET | `/api/reports`, `/api/reports/{executive\|security\|compliance}` | report types / generate |
| GET | `/api/simulator/scenarios` | attack scenarios |
| POST | `/api/simulator/run` | `{"scenario": "ransomware", "create_incident": true}` |
| GET | `/api/copilot/suggestions` | example questions |
| POST | `/api/copilot/ask` | `{"question": "..."}` |

## 📁 Project Structure

```
aegisAI/
├── aegis-dashboard/                # React + Vite frontend
│   └── src/
│       ├── App.jsx                 # Routes (pages are lazy-loaded)
│       ├── components/             # Layout (sidebar/header), ui primitives, ThreatGlobe, ProtectedRoute
│       ├── contexts/               # Auth state: token, current user, login/logout
│       ├── hooks/useApiData.js     # Authenticated fetch + polling; signs out on 401
│       ├── lib/format.js           # Colours, labels, date/number formatting
│       ├── pages/                  # One page per module + Login/Register
│       └── services/api.js         # Backend API client
├── backend/                        # FastAPI app (run as `uvicorn backend.main:app`)
│   ├── main.py                     # App, CORS, rate limiting, router registration
│   ├── auth.py                     # bcrypt hashing, JWT, role checks
│   ├── models.py / schemas.py      # SQLAlchemy models / Pydantic schemas
│   ├── simulation.py               # Simulated telemetry for modules without real data sources
│   ├── manage.py                   # CLI: make-admin
│   ├── routers/                    # auth, users, incidents, modules, insights, simulator, copilot
│   └── tests/                      # pytest API tests (SQLite)
└── docker-compose.yml              # PostgreSQL (+ Redis, not used yet)
```



## 🗺️ Roadmap

- [x] **Phase 1** — Executive Dashboard UI
- [x] **Phase 2** — Real authentication (JWT/RBAC) + PostgreSQL-backed data models
- [x] **Phase 3** — SOC module: alert queue, MITRE ATT&CK mapping; case management via Incidents *(simulated telemetry)*
- [x] **Phase 4** — NOC module: device/link monitoring, topology map *(simulated telemetry)*
- [x] **Phase 5** — CloudOps + DevSecOps: cloud inventory/cost/posture, vulnerability & secrets scanning *(simulated telemetry)*
- [x] **Phase 6** — AI Copilot: conversational assistant for ops/security queries *(rule-based)*
- [x] **Phase 7** — Analytics, Reports, interactive Digital Twin, Attack Simulator

**Next steps** toward production:

- Replace `backend/simulation.py` with real connectors (SIEM/EDR, SNMP/NetFlow, cloud provider APIs, scanner output)
- Back the AI Copilot with an LLM for free-form questions
- Alembic migrations instead of `create_all`
- Incident comments/timeline and audit log

## 👤 Author

**Meet Joshi**
B.E. Information Technology, Kadi Sarva Vishwavidyalaya

## 📄 License

This project is provided for educational and hackathon demonstration purposes.