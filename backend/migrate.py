"""Run Alembic migrations from code (used at API startup and by `python -m backend.manage migrate`)."""
from pathlib import Path

from alembic import command
from alembic.config import Config

BACKEND_DIR = Path(__file__).resolve().parent


def alembic_config() -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.attributes["configure_logger"] = False  # keep uvicorn's logging setup intact
    return cfg


def upgrade_to_head() -> None:
    command.upgrade(alembic_config(), "head")
