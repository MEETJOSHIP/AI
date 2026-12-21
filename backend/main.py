import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from backend import models
from backend.database import SessionLocal
from backend.limiter import limiter
from backend.migrate import upgrade_to_head
from backend.routers import audit, auth, copilot, incidents, insights, modules, simulator, users
from backend.services import detection, noc
from backend.services.audit import client_ip

log = logging.getLogger("aegis")


def _env_flag(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if _env_flag("AUTO_MIGRATE"):
        upgrade_to_head()  # Alembic: creates or upgrades the schema
    if _env_flag("NOC_SAMPLER"):
        noc.start_sampler()  # samples NIC counters so the NOC throughput chart has history
    yield
    noc.stop_sampler()


app = FastAPI(title="AegisAI API", version="0.2.0", lifespan=lifespan)

# --- Rate limiting: protects auth endpoints from brute-force / credential-stuffing ---
app.state.limiter = limiter


def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    # Being rate limited is itself a security signal; record it for the SOC
    db = SessionLocal()
    try:
        detection.record_event(db, detection.RATE_LIMITED, severity=models.Severity.medium, src_ip=client_ip(request),
                               message=f"Rate limit exceeded on {request.url.path}", detail={"path": request.url.path})
    except Exception:  # never turn a 429 into a 500
        log.exception("Could not record rate-limit event")
        db.rollback()
    finally:
        db.close()
    return _rate_limit_exceeded_handler(request, exc)


app.add_exception_handler(RateLimitExceeded, rate_limit_handler)

# --- CORS: only the frontend origins we actually run, not a wildcard ---
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:5174").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,  # the session cookie
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-API-Key"],
)

for router in (auth.router, users.router, incidents.router, modules.router,
               insights.router, simulator.router, copilot.router, audit.router):
    app.include_router(router)


@app.get("/api/health")
def health_check():
    return {"status": "ok"}
