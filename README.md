# AegisAI — Enterprise Operations Copilot

> AI-powered, unified security & infrastructure command center — Executive Dashboard prototype.

---

## 🖥️ Overview

AegisAI is a concept for a unified enterprise operations platform — bringing SOC, NOC, CloudOps, DevSecOps, and AI-driven insights into a single command center, inspired by tools like Microsoft Defender, Splunk, CrowdStrike, and Datadog.

This repository contains the **Executive Command Center** module: a fully functional, animated dashboard UI demonstrating the core visual and interaction design for the platform.

## ⚠️ Project Status

This is a **hackathon prototype**, not a production system.


| Layer                         | Status                                          |
| ----------------------------- | ----------------------------------------------- |
| Frontend UI                   | ✅ Fully functional                              |
| Auth (JWT) + Incidents API    | ✅ FastAPI + PostgreSQL                          |
| Active Incidents panel        | ✅ Live from the database once signed in         |
| Other dashboard panels        | 🎭 Simulated (mock data, randomized in-browser) |
| Cloud / security integrations | 🚧 Not yet built — see [Roadmap](#️-roadmap)    |

Apart from the Active Incidents panel, metrics and alerts are generated client-side for demo purposes and reset on page refresh. No real infrastructure, cloud account, or security tooling is connected.

## ✨ Features (this module)

- **Live KPI cards** — Security Score, Infrastructure/Network/Cloud Health with animated trend indicators
- **Animated 3D threat globe** — rotating point-sphere rendered on `<canvas>`, with pulsing attack arcs between simulated threat nodes
- **Live Alerts feed** — auto-updating alert stream with real relative timestamps
- **Active Incidents breakdown** — severity-classified incident counts
- **AI Recommendations panel**
- **Traffic Overview chart** — live-scrolling area chart (Recharts)
- **Core Modules Overview** — preview grid of the planned platform (SOC, NOC, CloudOps, DevSecOps, AI Copilot, Digital Twin, Incidents, Analytics, Reports, Attack Simulator)
- Dark, cyberpunk-inspired UI with an indigo/cyan accent system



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

### Build for production

```bash
cd aegis-dashboard
npm run build
npm run preview
```

### API overview

| Method | Path                      | Auth                 |
| ------ | ------------------------- | -------------------- |
| POST   | `/api/auth/register`      | public (5/min)       |
| POST   | `/api/auth/login`         | public (5/min)       |
| GET    | `/api/auth/me`            | any signed-in user   |
| GET    | `/api/incidents/`         | any signed-in user   |
| GET    | `/api/incidents/summary`  | any signed-in user   |
| POST   | `/api/incidents/`         | any signed-in user   |
| PATCH  | `/api/incidents/{id}`     | any signed-in user   |
| DELETE | `/api/incidents/{id}`     | admin or manager     |

New accounts always get the `soc_analyst` role. To promote a user, update the `role` column in the database.

## 📁 Project Structure

```
aegisAI/
├── aegis-dashboard/            # React + Vite frontend
│   └── src/
│       ├── App.jsx             # Routes
│       ├── contexts/           # Auth state (token storage, login/logout)
│       ├── components/         # ProtectedRoute
│       ├── pages/              # Login, Register, Dashboard
│       └── services/api.js     # Backend API client
├── backend/                    # FastAPI app (run as `uvicorn backend.main:app`)
│   ├── main.py                 # App, CORS, rate limiting
│   ├── auth.py                 # Password hashing, JWT, role checks
│   ├── models.py / schemas.py  # SQLAlchemy models / Pydantic schemas
│   └── routers/                # auth, incidents
└── docker-compose.yml          # PostgreSQL + Redis
```



## 🗺️ Roadmap

This dashboard is Phase 1 of a larger planned platform:

- [x] **Phase 1** — Executive Dashboard UI (this repo)
- [x] **Phase 2** — Real authentication (JWT/RBAC) + PostgreSQL-backed data models
- [ ] **Phase 3** — SOC module: threat detection, MITRE ATT&CK mapping, case management
- [ ] **Phase 4** — NOC module: device/network monitoring, topology map
- [ ] **Phase 5** — CloudOps + DevSecOps: cloud resource monitoring, vulnerability & secrets scanning
- [ ] **Phase 6** — AI Copilot: conversational assistant for ops/security queries
- [ ] **Phase 7** — Analytics, Reports, and interactive Digital Twin (React Flow)



## 👤 Author

**Meet Joshi**
B.E. Information Technology, Kadi Sarva Vishwavidyalaya

## 📄 License

This project is provided for educational and hackathon demonstration purposes.