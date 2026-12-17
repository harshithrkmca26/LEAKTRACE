"""Persist file classifications, DLP policy, evaluations, approvals, and alerts.

Revision ID: 0003_dlp
Revises: 0002_identity_sessions
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_dlp"
down_revision = "0002_identity_sessions"
branch_labels = None
depends_on = None

CLASSIFICATIONS = "'PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'HIGHLY_CONFIDENTIAL'"
CHANNELS = "'USB', 'CLOUD', 'EMAIL', 'EXTERNAL_SHARE', 'OTHER'"
ACTIONS = "'ALLOW', 'REQUIRE_APPROVAL', 'DENY'"


def upgrade() -> None:
    op.create_table(
        "file_classifications",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("resource_key", sa.String(1024), nullable=False),
        sa.Column("sha256", sa.String(64)),
        sa.Column("classification", sa.String(24), nullable=False),
        sa.Column("created_by_subject", sa.String(255), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("device_id", "resource_key", name="uq_file_classification_device_resource"),
        sa.CheckConstraint(f"classification IN ({CLASSIFICATIONS})", name="ck_file_classifications_value"),
        sa.CheckConstraint("sha256 IS NULL OR sha256 ~ '^[0-9a-fA-F]{64}$'", name="ck_file_classifications_sha256"),
    )
    op.create_index("ix_file_classifications_classification", "file_classifications", ["classification"])

    op.create_table(
        "dlp_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(160), nullable=False, unique=True),
        sa.Column("classification", sa.String(24), nullable=False),
        sa.Column("channel", sa.String(24), nullable=False),
        sa.Column("action", sa.String(24), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("destination", sa.String(512)),
        sa.Column("approved_destination_required", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by_subject", sa.String(255), nullable=False),
        sa.Column("updated_by_subject", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(f"classification IN ({CLASSIFICATIONS})", name="ck_dlp_policies_classification"),
        sa.CheckConstraint(f"channel IN ({CHANNELS})", name="ck_dlp_policies_channel"),
        sa.CheckConstraint(f"action IN ({ACTIONS})", name="ck_dlp_policies_action"),
        sa.CheckConstraint("priority BETWEEN -100000 AND 100000", name="ck_dlp_policies_priority"),
    )
    op.create_index("ix_dlp_policies_match", "dlp_policies", ["classification", "channel", "enabled", "priority"])

    op.create_table(
        "approved_destinations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("channel", sa.String(24), nullable=False),
        sa.Column("destination_key", sa.String(512), nullable=False),
        sa.Column("display_name", sa.String(160), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("approved_by_subject", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("channel", "destination_key", name="uq_approved_destination_channel_key"),
        sa.CheckConstraint(f"channel IN ({CHANNELS})", name="ck_approved_destinations_channel"),
    )
    op.create_index("ix_approved_destinations_enabled", "approved_destinations", ["enabled", "expires_at"])

    op.create_table(
        "file_sharing_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("source_request_id", sa.String(160), nullable=False),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="SET NULL")),
        sa.Column("resource_key", sa.String(1024), nullable=False),
        sa.Column("classification", sa.String(24)),
        sa.Column("channel", sa.String(24), nullable=False),
        sa.Column("destination_key", sa.String(512), nullable=False),
        sa.Column("policy_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("dlp_policies.id", ondelete="SET NULL")),
        sa.Column("approval_request_id", postgresql.UUID(as_uuid=True)),
        sa.Column("assessment_type", sa.String(32), server_default="pre_transfer_evaluation", nullable=False),
        sa.Column("decision", sa.String(24), nullable=False),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.Column("enforcement_status", sa.String(24), server_default="NOT_ENFORCED", nullable=False),
        sa.Column("request_subject", sa.String(255), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("device_id", "source_request_id", name="uq_file_sharing_source_request"),
        sa.CheckConstraint(f"classification IS NULL OR classification IN ({CLASSIFICATIONS})", name="ck_file_sharing_events_classification"),
        sa.CheckConstraint(f"channel IN ({CHANNELS})", name="ck_file_sharing_events_channel"),
        sa.CheckConstraint(f"decision IN ({ACTIONS})", name="ck_file_sharing_events_decision"),
        sa.CheckConstraint("enforcement_status = 'NOT_ENFORCED'", name="ck_file_sharing_events_enforcement_status"),
    )
    op.create_index("ix_file_sharing_events_time", "file_sharing_events", ["evaluated_at"])
    op.create_index("ix_file_sharing_events_device_time", "file_sharing_events", ["device_id", "evaluated_at"])
    op.create_index("ix_file_sharing_events_classification_time", "file_sharing_events", ["classification", "evaluated_at"])

    op.create_table(
        "sharing_approval_requests",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("sharing_event_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("file_sharing_events.id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("requester_subject", sa.String(255), nullable=False),
        sa.Column("status", sa.String(16), server_default="pending", nullable=False),
        sa.Column("justification", sa.String(1000)),
        sa.Column("reviewer_subject", sa.String(255)),
        sa.Column("decision_reason", sa.String(500)),
        sa.Column("requested_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('pending', 'approved', 'denied', 'expired')", name="ck_sharing_approval_status"),
    )
    op.create_index("ix_sharing_approval_status_time", "sharing_approval_requests", ["status", "requested_at"])
    op.create_foreign_key(
        "fk_file_sharing_approval_request",
        "file_sharing_events",
        "sharing_approval_requests",
        ["approval_request_id"],
        ["id"],
        ondelete="SET NULL",
        deferrable=True,
        initially="DEFERRED",
    )

    op.create_table(
        "security_alerts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("alert_type", sa.String(100), nullable=False),
        sa.Column("risk_level", sa.String(16), nullable=False),
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="SET NULL")),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("sharing_event_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("file_sharing_events.id", ondelete="SET NULL")),
        sa.Column("description", sa.String(512), nullable=False),
        sa.Column("recommended_response", sa.String(512), nullable=False),
        sa.Column("status", sa.String(24), server_default="open", nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name="ck_security_alerts_risk"),
        sa.CheckConstraint("status IN ('open', 'investigating', 'resolved')", name="ck_security_alerts_status"),
    )
    op.create_index("ix_security_alerts_status_time", "security_alerts", ["status", "occurred_at"])
    op.create_index("ix_security_alerts_device_time", "security_alerts", ["device_id", "occurred_at"])

    op.execute(
        "CREATE TRIGGER sentinel_file_sharing_events_append_only BEFORE UPDATE OR DELETE ON file_sharing_events "
        "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_immutable_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS sentinel_file_sharing_events_append_only ON file_sharing_events")
    op.drop_index("ix_security_alerts_device_time", table_name="security_alerts")
    op.drop_index("ix_security_alerts_status_time", table_name="security_alerts")
    op.drop_table("security_alerts")
    op.drop_constraint("fk_file_sharing_approval_request", "file_sharing_events", type_="foreignkey")
    op.drop_index("ix_sharing_approval_status_time", table_name="sharing_approval_requests")
    op.drop_table("sharing_approval_requests")
    op.drop_index("ix_file_sharing_events_classification_time", table_name="file_sharing_events")
    op.drop_index("ix_file_sharing_events_device_time", table_name="file_sharing_events")
    op.drop_index("ix_file_sharing_events_time", table_name="file_sharing_events")
    op.drop_table("file_sharing_events")
    op.drop_index("ix_approved_destinations_enabled", table_name="approved_destinations")
    op.drop_table("approved_destinations")
    op.drop_index("ix_dlp_policies_match", table_name="dlp_policies")
    op.drop_table("dlp_policies")
    op.drop_index("ix_file_classifications_classification", table_name="file_classifications")
    op.drop_table("file_classifications")
