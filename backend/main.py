import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from backend.database import engine, Base
from backend.limiter import limiter
from backend.routers import auth, copilot, incidents, insights, modules, simulator, users


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Creates tables if they don't exist yet (fine for a hackathon; use Alembic for real migrations later)
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title="AegisAI API", version="0.1.0", lifespan=lifespan)

# --- Rate limiting: protects auth endpoints from brute-force / credential-stuffing ---
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# --- CORS: only the frontend origins we actually run locally, not a wildcard ---
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:5174").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

for router in (auth.router, users.router, incidents.router, modules.router,
               insights.router, simulator.router, copilot.router):
    app.include_router(router)


@app.get("/api/health")
def health_check():
    return {"status": "ok"}
