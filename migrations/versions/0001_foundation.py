"""Initial identity, device, telemetry, and append-only audit foundation.

Revision ID: 0001_foundation
Revises:
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_foundation"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "departments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(160), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_table(
        "employees",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("department_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("departments.id", ondelete="SET NULL")),
        sa.Column("display_name", sa.String(200), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_table(
        "roles",
        sa.Column("name", sa.String(80), primary_key=True, nullable=False),
        sa.Column("description", sa.String(300), nullable=False),
    )
    op.create_table(
        "employee_roles",
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("role_name", sa.String(80), sa.ForeignKey("roles.name", ondelete="CASCADE"), primary_key=True),
        sa.Column("granted_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("granted_by_subject", sa.String(255)),
    )
    op.create_table(
        "devices",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("owner_employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="SET NULL")),
        sa.Column("status", sa.String(24), server_default="enrolled", nullable=False),
        sa.Column("enrolled_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("status IN ('enrolled', 'revoked', 'quarantined')", name="ck_devices_status"),
    )
    op.create_table(
        "endpoint_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("source_event_id", sa.String(160), nullable=False),
        sa.Column("event_type", sa.String(80), nullable=False),
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="SET NULL")),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.UniqueConstraint("device_id", "source_event_id", name="uq_endpoint_source_event"),
    )
    op.create_index("ix_endpoint_events_received_at", "endpoint_events", ["received_at"])
    op.create_index("ix_endpoint_events_employee_time", "endpoint_events", ["employee_id", "occurred_at"])
    op.create_index("ix_endpoint_events_device_time", "endpoint_events", ["device_id", "occurred_at"])
    op.create_index("ix_endpoint_events_type_time", "endpoint_events", ["event_type", "occurred_at"])

    op.create_table(
        "audit_chain_head",
        sa.Column("id", sa.SmallInteger(), primary_key=True, nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("head_hash", sa.String(64), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_audit_chain_head_singleton"),
    )
    op.execute(
        "INSERT INTO audit_chain_head (id, sequence, head_hash) "
        "VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000')"
    )
    op.create_table(
        "audit_chain_entries",
        sa.Column("sequence", sa.BigInteger(), primary_key=True, nullable=False),
        sa.Column("previous_hash", sa.String(64), nullable=False),
        sa.Column("entry_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_subject", sa.String(255)),
        sa.Column("action", sa.String(120), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
    )
    op.create_index("ix_audit_chain_entries_occurred_at", "audit_chain_entries", ["occurred_at"])
    op.execute(
        "CREATE FUNCTION sentinel_reject_immutable_mutation() RETURNS trigger AS $$ "
        "BEGIN RAISE EXCEPTION 'telemetry and audit records are append-only'; END; $$ LANGUAGE plpgsql"
    )
    op.execute(
        "CREATE TRIGGER sentinel_audit_append_only BEFORE UPDATE OR DELETE ON audit_chain_entries "
        "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_immutable_mutation()"
    )
    op.execute(
        "CREATE TRIGGER sentinel_endpoint_events_append_only BEFORE UPDATE OR DELETE ON endpoint_events "
        "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_immutable_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS sentinel_audit_append_only ON audit_chain_entries")
    op.execute("DROP TRIGGER IF EXISTS sentinel_endpoint_events_append_only ON endpoint_events")
    op.execute("DROP FUNCTION IF EXISTS sentinel_reject_immutable_mutation()")
    op.drop_index("ix_audit_chain_entries_occurred_at", table_name="audit_chain_entries")
    op.drop_table("audit_chain_entries")
    op.drop_table("audit_chain_head")
    op.drop_index("ix_endpoint_events_type_time", table_name="endpoint_events")
    op.drop_index("ix_endpoint_events_device_time", table_name="endpoint_events")
    op.drop_index("ix_endpoint_events_employee_time", table_name="endpoint_events")
    op.drop_index("ix_endpoint_events_received_at", table_name="endpoint_events")
    op.drop_table("endpoint_events")
    op.drop_table("devices")
    op.drop_table("employee_roles")
    op.drop_table("roles")
    op.drop_table("employees")
    op.drop_table("departments")
