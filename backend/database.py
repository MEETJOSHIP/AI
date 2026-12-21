import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

# Load backend/.env (variables already set in the environment take precedence)
load_dotenv(Path(__file__).parent / ".env")

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://aegis:aegis@localhost:5432/aegisdb",
)

if DATABASE_URL.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}
elif DATABASE_URL.startswith("postgresql"):
    # All timestamps are handled as UTC. Pin the session timezone so a server configured
    # for local time (e.g. Asia/Calcutta) doesn't shift values stored in
    # "timestamp without time zone" columns.
    _connect_args = {"options": "-c timezone=UTC"}
else:
    _connect_args = {}

engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=_connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
