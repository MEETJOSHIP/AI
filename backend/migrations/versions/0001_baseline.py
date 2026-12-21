"""Baseline: users and incidents.

Databases created before migrations existed (by Base.metadata.create_all) already have these
tables; they are left untouched and simply stamped at this revision.

Revision ID: 0001
Revises:
Create Date: 2026-12-21
"""
from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

ROLES = ("admin", "soc_analyst", "noc_engineer", "cloud_engineer", "manager")
SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("open", "investigating", "resolved")


def _enum(values, name):
    return sa.Enum(*values, name=name, native_enum=False, length=32)


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "users" not in existing:
        op.create_table(
            "users",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("email", sa.String(), nullable=False),
            sa.Column("hashed_password", sa.String(), nullable=False),
            sa.Column("full_name", sa.String(), nullable=False),
            sa.Column("role", _enum(ROLES, "role"), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_users_email", "users", ["email"], unique=True)
    if "incidents" not in existing:
        op.create_table(
            "incidents",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("title", sa.String(), nullable=False),
            sa.Column("description", sa.String(), nullable=False),
            sa.Column("severity", _enum(SEVERITIES, "severity"), nullable=False),
            sa.Column("status", _enum(STATUSES, "status"), nullable=False),
            sa.Column("assigned_to", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    op.drop_table("incidents")
    op.drop_index("ix_users_email", table_name="users")
    op.drop_table("users")
