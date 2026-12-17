"""Add scoped forensic cases, immutable evidence manifests, and custody chains.

Revision ID: 0004_forensics
Revises: 0003_dlp
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0004_forensics"
down_revision = "0003_dlp"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "forensic_cases",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("case_number", sa.String(32), nullable=False, unique=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.String(2000), server_default="", nullable=False),
        sa.Column("status", sa.String(24), server_default="open", nullable=False),
        sa.Column("severity", sa.String(16), server_default="MEDIUM", nullable=False),
        sa.Column("created_by_subject", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("status IN ('open', 'investigating', 'closed')", name="ck_forensic_cases_status"),
        sa.CheckConstraint("severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name="ck_forensic_cases_severity"),
    )
    op.create_index("ix_forensic_cases_status_created", "forensic_cases", ["status", "created_at"])

    op.create_table(
        "forensic_case_assignments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("forensic_cases.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("assigned_by_subject", sa.String(255), nullable=False),
        sa.Column("assigned_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("case_id", "employee_id", name="uq_forensic_case_assignment"),
    )
    op.create_index("ix_forensic_case_assignments_employee_active", "forensic_case_assignments", ["employee_id", "revoked_at"])

    op.create_table(
        "forensic_evidence",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("forensic_cases.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("source_event_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("endpoint_events.id", ondelete="RESTRICT")),
        sa.Column("source_device_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("employee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("employees.id", ondelete="SET NULL")),
        sa.Column("evidence_type", sa.String(32), nullable=False),
        sa.Column("source_reference", sa.String(1024), nullable=False),
        sa.Column("original_file_sha256", sa.String(64)),
        sa.Column("manifest", postgresql.JSONB(), nullable=False),
        sa.Column("manifest_sha256", sa.String(64), nullable=False),
        sa.Column("integrity_scope", sa.String(24), nullable=False),
        sa.Column("collected_by_subject", sa.String(255), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("original_occurred_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "evidence_type IN ('endpoint_event_snapshot', 'file_reference', 'other_reference')",
            name="ck_forensic_evidence_type",
        ),
        sa.CheckConstraint("integrity_scope IN ('manifest_only', 'reference_only')", name="ck_forensic_evidence_integrity_scope"),
        sa.CheckConstraint("original_file_sha256 IS NULL OR original_file_sha256 ~ '^[0-9a-fA-F]{64}$'", name="ck_forensic_evidence_original_hash"),
        sa.CheckConstraint("manifest_sha256 ~ '^[0-9a-f]{64}$'", name="ck_forensic_evidence_manifest_hash"),
    )
    op.create_index("ix_forensic_evidence_case_collected", "forensic_evidence", ["case_id", "collected_at"])
    op.create_index("ix_forensic_evidence_device_collected", "forensic_evidence", ["source_device_id", "collected_at"])
    op.create_index("ix_forensic_evidence_event", "forensic_evidence", ["source_event_id"])

    op.create_table(
        "evidence_chain_of_custody",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("forensic_evidence.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("previous_hash", sa.String(64), nullable=False),
        sa.Column("entry_hash", sa.String(64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_subject", sa.String(255), nullable=False),
        sa.Column("action", sa.String(80), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.UniqueConstraint("evidence_id", "sequence", name="uq_evidence_custody_sequence"),
        sa.UniqueConstraint("entry_hash", name="uq_evidence_custody_hash"),
        sa.CheckConstraint("sequence >= 1", name="ck_evidence_custody_sequence"),
        sa.CheckConstraint("previous_hash ~ '^[0-9a-f]{64}$'", name="ck_evidence_custody_previous_hash"),
        sa.CheckConstraint("entry_hash ~ '^[0-9a-f]{64}$'", name="ck_evidence_custody_entry_hash"),
    )
    op.create_index("ix_evidence_custody_evidence_time", "evidence_chain_of_custody", ["evidence_id", "occurred_at"])

    op.execute(
        "CREATE TRIGGER sentinel_forensic_evidence_append_only BEFORE UPDATE OR DELETE ON forensic_evidence "
        "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_immutable_mutation()"
    )
    op.execute(
        "CREATE TRIGGER sentinel_evidence_custody_append_only BEFORE UPDATE OR DELETE ON evidence_chain_of_custody "
        "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_immutable_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS sentinel_evidence_custody_append_only ON evidence_chain_of_custody")
    op.execute("DROP TRIGGER IF EXISTS sentinel_forensic_evidence_append_only ON forensic_evidence")
    op.drop_index("ix_evidence_custody_evidence_time", table_name="evidence_chain_of_custody")
    op.drop_table("evidence_chain_of_custody")
    op.drop_index("ix_forensic_evidence_event", table_name="forensic_evidence")
    op.drop_index("ix_forensic_evidence_device_collected", table_name="forensic_evidence")
    op.drop_index("ix_forensic_evidence_case_collected", table_name="forensic_evidence")
    op.drop_table("forensic_evidence")
    op.drop_index("ix_forensic_case_assignments_employee_active", table_name="forensic_case_assignments")
    op.drop_table("forensic_case_assignments")
    op.drop_index("ix_forensic_cases_status_created", table_name="forensic_cases")
    op.drop_table("forensic_cases")
