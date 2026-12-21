# AegisAI — Enterprise Operations Copilot

> Unified security & infrastructure command center: SOC, NOC, CloudOps, DevSecOps, incidents and an ops copilot in one app.

---

## 🖥️ Overview

AegisAI is a concept for a unified enterprise operations platform — bringing SOC, NOC, CloudOps, DevSecOps, and AI-driven insights into a single command center, inspired by tools like Microsoft Defender, Splunk, CrowdStrike, and Datadog.

This repository contains the full working prototype: a FastAPI backend with JWT auth and role-based access, a PostgreSQL-backed incident workflow, and a React frontend with a page for each of the platform's ten modules.

## ⚠️ Project Status

A working prototype that is close to a pilot: real auth, migrations, an audit trail and real data sources for every module except CloudOps. It is not hardened for internet-facing production yet (see **Next steps**).

| Area | Data source |
| --- | --- |
| Auth, roles, user management, audit log | ✅ Database (httpOnly cookie sessions + CSRF, or Bearer tokens for scripts) |
| Incidents (create / assign / triage / delete, paged) | ✅ Database |
| SOC alerts | ✅ Detection rules over real security events: failed/successful logins, rate limits, role changes, and events pushed to the ingest API |
| NOC + Digital Twin | ✅ Live TCP checks of configurable targets, plus CPU / memory / disk / network of the API host (psutil) |
| DevSecOps | ✅ Scans this repository: pinned dependencies against [OSV.dev](https://osv.dev), git-tracked files for secrets, git status |
| Dashboard, Analytics, Reports | ✅ Computed from the above |
| AI Copilot | ✅ Claude (`claude-opus-5-5`) with read-only tools over live data, or rule-based when no Claude credentials are configured |
| CloudOps | 🎭 Simulated (no cloud account connected) |
| Attack Simulator | 🎭 Simulated runs; can open real incidents |

Every panel carries a **Live** or **Simulated** badge, and every API response has a `simulated` flag.

## ✨ Modules

| Page | What it does |
| --- | --- |
| **Command Center** | Security score, service reachability, host headroom and patch health KPIs; latest alerts; incidents by severity; recommendations; host network traffic |
| **Incidents** | Create incidents; change status, severity and assignee inline; filter; page through 20 at a time; delete (admin/manager) |
| **SOC** | Alert queue (acknowledge as admin/manager/SOC analyst), alerts by MITRE ATT&CK tactic and technique, top event sources, recent security events |
| **NOC** | Reachability and latency of monitored targets, API host health, throughput chart; admins and NOC engineers add/remove targets |
| **CloudOps** | AWS/Azure/GCP inventory and spend, compliance scores, posture findings *(simulated)* |
| **DevSecOps** | Run a scan: known vulnerabilities with fix versions, leaked secrets (masked), recent commits |
| **AI Copilot** | Ask about incidents, alerts, targets and scans; each answer is labelled with the engine that wrote it |
| **Digital Twin** | The NOC's checks drawn as a map; click a node for its address and latency |
| **Analytics** | 14-day incident trend, status breakdown, MTTR, alerts and security events per day |
| **Reports** | Executive, security and compliance reports; export CSV / JSON or print to PDF |
| **Attack Simulator** | Run phishing, ransomware, brute-force or exfiltration kill chains *(simulated)*; optionally open an incident |
| **Audit Log** | Who did what, filterable by action (admin/manager) |
| **User Management** | Admins change user roles (the last admin cannot be demoted) |

## 🛠️ Tech Stack

**Frontend:** React 19, React Router 7, Vite, Tailwind CSS v4, Recharts, Lucide icons

**Backend:** FastAPI, SQLAlchemy 2 + PostgreSQL 16, Alembic migrations, PyJWT + bcrypt, slowapi rate limits, psutil, Anthropic Python SDK

## 🚀 Getting Started

### Prerequisites

- Node.js 22+ and npm
- Python 3.12
- Docker Desktop (for PostgreSQL)

### 1. Database

```bash
docker compose up -d db     # PostgreSQL on host port 5433
```

### 2. Backend (run from the repository root)

```bash
python -m venv venv
venv\Scripts\activate          # macOS/Linux: source venv/bin/activate
pip install -r backend/requirements.txt
copy backend\.env.example backend\.env   # macOS/Linux: cp backend/.env.example backend/.env
# edit backend/.env: set JWT_SECRET_KEY (and INGEST_API_KEY if sensors will push events)
python -m backend.manage seed   # applies migrations, then adds demo users, incidents and SOC activity
uvicorn backend.main:app --reload
```

`seed` creates five demo users (`admin@example.com`, `maya.manager@example.com`, `sam.analyst@example.com`, `nikhil.noc@example.com`, `chloe.cloud@example.com`). They get the password in `SEED_PASSWORD`, or a random one printed once. Running it again changes nothing. Skip it for an empty install: the API applies migrations on startup (`AUTO_MIGRATE=true`).

The API runs at http://localhost:8000; interactive docs are at http://localhost:8000/docs.

### 3. Frontend

```bash
cd aegis-dashboard
npm install
npm run dev
```

Open http://localhost:5173 and sign in.

### 4. Admin commands

```bash
python -m backend.manage migrate                  # apply Alembic migrations
python -m backend.manage seed                     # demo data (idempotent)
python -m backend.manage make-admin you@company.com
```

New accounts always get the `soc_analyst` role.

### 5. AI Copilot with Claude (optional)

On the API host, sign in once with `ant auth login` and set `COPILOT_ENGINE=claude` in `backend/.env`, or set `ANTHROPIC_API_KEY` there. Restart the API. Claude reads platform data only through read-only tools. If it can't be reached, the rule-based engine answers and the UI says so. If you use Claude Code and it warns that its own `/login` is expiring, run `/login` first.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | — | PostgreSQL URL (SQLite works for tests) |
| `JWT_SECRET_KEY` | — | Signs session tokens (required) |
| `ALLOWED_ORIGINS` | `http://localhost:5173,…` | Frontend origins allowed by CORS |
| `COOKIE_SECURE` | `false` | Set `true` behind HTTPS |
| `INGEST_API_KEY` | empty (ingest disabled) | `X-API-Key` for `POST /api/soc/events` |
| `COPILOT_ENGINE` | `auto` | `auto`, `claude` or `rules` |
| `COPILOT_MODEL` | `claude-opus-5-5` | Claude model for the copilot |
| `AUTO_MIGRATE` / `NOC_SAMPLER` | `true` | Migrate on startup / sample NIC counters every 10 s |
| `SEED_PASSWORD` | random | Password for demo users created by `seed` |

### Sending security events (ingest API)

```bash
curl -X POST http://localhost:8000/api/soc/events \
  -H "X-API-Key: $INGEST_API_KEY" -H "Content-Type: application/json" \
  -d '[{"event_type":"edr.process_blocked","source":"edr","severity":"high",
        "message":"PowerShell download cradle blocked","src_ip":"10.0.4.12","technique":"T1059.001"}]'
```

Batches of 1–100 events, 120 requests/min. High and critical events raise an alert. Repeats within 30 minutes are merged into one alert.

## 🧪 Testing

| Suite | Kind | Command |
| --- | --- | --- |
| `backend/tests/` (147 tests, 94% branch coverage) | Whitebox: unit tests for detection rules, scanners, auth/CSRF, migrations and the copilot loop; API tests through FastAPI's TestClient on SQLite. Network calls are faked. | `python -m pytest --cov` |
| `blackbox/` (74 tests) | Blackbox: HTTP-only tests against a running API using equivalence classes and boundary values (paging limits, field lengths, ports, batch sizes), auth/CSRF/RBAC and injection probes | `AEGIS_PASSWORD=<seed password> python -m pytest blackbox -o addopts=""` |
| `aegis-dashboard/e2e/browser.mjs` | Blackbox: headless Chrome/Edge drives every page (login, cookies, paging, alert ack, NOC targets, scans, copilot, roles, mobile layout, logout, forged cookie) | `E2E_PASSWORD=<seed password> node aegis-dashboard/e2e/browser.mjs` |
| Frontend static checks | Lint and production build | `cd aegis-dashboard && npm run lint && npm run build` |

The blackbox and E2E suites need the seeded database, the API on :8000 and the dashboard on :5173. They leave behind a few test events, alerts and users. `.github/workflows/ci.yml` runs all four suites on every push and pull request.

### API overview

Browsers authenticate with the `aegis_session` httpOnly cookie set by login, and must send the `X-CSRF-Token` header (from the login or `/me` response) on POST/PATCH/DELETE. Scripts can send `Authorization: Bearer <access_token>` instead.

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/api/auth/register`, `/api/auth/login` | public, 5/min each |
| POST | `/api/auth/logout` | clears the session cookie |
| GET | `/api/auth/me` | current user + CSRF token |
| GET / PATCH | `/api/users/`, `/api/users/{id}/role` | role changes are **admin only** |
| GET / POST | `/api/incidents/?status=&severity=&limit=&offset=` | paged list `{items,total,limit,offset}` / create |
| PATCH / DELETE | `/api/incidents/{id}` | delete is **admin or manager** |
| GET | `/api/audit/?action=&actor=&limit=&offset=` | **admin or manager** |
| GET | `/api/dashboard/overview`, `/api/soc/overview`, `/api/noc/overview`, `/api/twin/topology`, `/api/devsecops/overview`, `/api/cloud/overview` | module data |
| PATCH | `/api/soc/alerts/{id}` | acknowledge / reopen (admin, manager, SOC analyst) |
| POST | `/api/soc/events` | ingest, `X-API-Key` |
| POST / DELETE | `/api/noc/targets`, `/api/noc/targets/{id}` | admin or NOC engineer |
| POST | `/api/devsecops/scan` | 5/min |
| GET | `/api/analytics/overview`, `/api/reports`, `/api/reports/{type}` | |
| GET / POST | `/api/simulator/scenarios`, `/api/simulator/run` | |
| GET / POST | `/api/copilot/suggestions`, `/api/copilot/info`, `/api/copilot/ask` | ask: 20/min |

## 📁 Project Structure

```
aegisAI/
├── aegis-dashboard/                # React + Vite frontend
│   ├── e2e/browser.mjs             # Browser end-to-end test (Chrome/Edge over DevTools protocol)
│   └── src/
│       ├── contexts/               # Session state (cookie session, CSRF token in memory)
│       ├── hooks/useApiData.js     # Fetch + polling; signs out on 401
│       ├── pages/                  # One page per module + Login/Register/Audit Log
│       └── services/api.js         # API client (credentials: include, X-CSRF-Token)
├── backend/                        # FastAPI app (run as `uvicorn backend.main:app`)
│   ├── main.py                     # App, CORS, rate limits, startup migrations, NOC sampler
│   ├── auth.py                     # bcrypt, JWT, cookie sessions, CSRF, role checks
│   ├── models.py / schemas.py      # SQLAlchemy models / Pydantic schemas
│   ├── migrations/                 # Alembic revisions
│   ├── services/                   # detection, soc, noc, devsecops, overview, copilot_ai, audit
│   ├── simulation.py               # CloudOps + attack simulator (the remaining simulated parts)
│   ├── manage.py                   # CLI: migrate, seed, make-admin
│   ├── routers/                    # HTTP endpoints
│   └── tests/                      # Whitebox tests (SQLite)
├── blackbox/                       # Blackbox HTTP tests against a running API
├── .github/workflows/ci.yml        # CI: tests, coverage, lint, build, blackbox, E2E
└── docker-compose.yml              # PostgreSQL (+ Redis, not used yet)
```

## 🗺️ Roadmap

- [x] Phases 1–7: dashboard, JWT/RBAC, SOC, NOC, CloudOps, DevSecOps, copilot, analytics, reports, twin, simulator
- [x] Alembic migrations, seed command, paging, audit log
- [x] Cookie sessions with CSRF protection instead of tokens in localStorage
- [x] Real data sources for SOC, NOC, Digital Twin and DevSecOps; Claude-backed copilot
- [x] Whitebox, blackbox and browser E2E tests in CI

**Next steps** toward production:

- Connect a real cloud account (AWS/Azure/GCP APIs) to replace the simulated CloudOps data
- Point real sensors (EDR, IDS, firewall) at the ingest API; add SNMP/NetFlow for network devices
- Shared rate-limit storage (Redis) when running more than one API instance; HTTPS with `COOKIE_SECURE=true`
- Incident comments/timeline; alert-to-incident escalation

## 👤 Author

**Meet Joshi**
B.E. Information Technology, Kadi Sarva Vishwavidyalaya

## 📄 License

This project is provided for educational and hackathon demonstration purposes.