"""Map external identities and track authenticated employee sessions.

Revision ID: 0002_identity_sessions
Revises: 0001_foundation
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002_identity_sessions"
down_revision = "0001_foundation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "domain_accounts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="CASCADE"), nullable=False),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column("username", sa.String(255)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("issuer", "subject", name="uq_domain_account_identity"),
    )
    op.create_index("ix_domain_accounts_employee", "domain_accounts", ["employee_id"])

    op.create_table(
        "authentication_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="SET NULL")),
        sa.Column("idp_issuer", sa.String(512), nullable=False),
        sa.Column("idp_subject", sa.String(255), nullable=False),
        sa.Column("username", sa.String(255)),
        sa.Column("client_ip", sa.String(45)),
        sa.Column("authentication_method", sa.String(255), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(80)),
        sa.Column("occurred_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("outcome IN ('success', 'denied')", name="ck_authentication_logs_outcome"),
    )
    op.create_index("ix_authentication_logs_subject_time", "authentication_logs", ["idp_issuer", "idp_subject", "occurred_at"])
    op.create_index("ix_authentication_logs_employee_time", "authentication_logs", ["employee_id", "occurred_at"])
    op.execute(
        "CREATE TRIGGER sentinel_authentication_logs_append_only BEFORE UPDATE OR DELETE ON authentication_logs "
        "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_immutable_mutation()"
    )

    op.create_table(
        "employee_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("idp_issuer", sa.String(512), nullable=False),
        sa.Column("idp_subject", sa.String(255), nullable=False),
        sa.Column("start_request_key", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("authentication_method", sa.String(255), nullable=False),
        sa.Column("client_ip", sa.String(45)),
        sa.Column("login_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("logout_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(16), server_default="active", nullable=False),
        sa.Column("termination_reason", sa.String(80)),
        sa.UniqueConstraint("idp_issuer", "idp_subject", "start_request_key", name="uq_session_start_request"),
        sa.CheckConstraint("status IN ('active', 'terminated')", name="ck_employee_sessions_status"),
    )
    op.create_index("ix_employee_sessions_employee_status", "employee_sessions", ["employee_id", "status"])
    op.create_index("ix_employee_sessions_subject_status", "employee_sessions", ["idp_issuer", "idp_subject", "status"])
    op.create_index("ix_employee_sessions_login_at", "employee_sessions", ["login_at"])


def downgrade() -> None:
    op.drop_index("ix_employee_sessions_login_at", table_name="employee_sessions")
    op.drop_index("ix_employee_sessions_subject_status", table_name="employee_sessions")
    op.drop_index("ix_employee_sessions_employee_status", table_name="employee_sessions")
    op.drop_table("employee_sessions")
    op.execute("DROP TRIGGER IF EXISTS sentinel_authentication_logs_append_only ON authentication_logs")
    op.drop_index("ix_authentication_logs_employee_time", table_name="authentication_logs")
    op.drop_index("ix_authentication_logs_subject_time", table_name="authentication_logs")
    op.drop_table("authentication_logs")
    op.drop_index("ix_domain_accounts_employee", table_name="domain_accounts")
    op.drop_table("domain_accounts")
