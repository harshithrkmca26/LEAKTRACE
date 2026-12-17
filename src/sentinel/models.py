"""Initial PostgreSQL ORM schema. Expand in lockstep with Alembic migrations."""

from datetime import datetime
import uuid

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Department(Base):
    __tablename__ = "departments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(160), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Employee(Base):
    __tablename__ = "employees"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    department_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("departments.id", ondelete="SET NULL"))
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Role(Base):
    __tablename__ = "roles"

    name: Mapped[str] = mapped_column(String(80), primary_key=True)
    description: Mapped[str] = mapped_column(String(300), nullable=False)


class EmployeeRole(Base):
    __tablename__ = "employee_roles"

    employee_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("employees.id", ondelete="CASCADE"), primary_key=True
    )
    role_name: Mapped[str] = mapped_column(ForeignKey("roles.name", ondelete="CASCADE"), primary_key=True)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    granted_by_subject: Mapped[str | None] = mapped_column(String(255))


class DomainAccount(Base):
    __tablename__ = "domain_accounts"
    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_domain_account_identity"),
        Index("ix_domain_accounts_employee", "employee_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    employee_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("employees.id", ondelete="CASCADE"), nullable=False)
    issuer: Mapped[str] = mapped_column(String(512), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    username: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AuthenticationLog(Base):
    __tablename__ = "authentication_logs"
    __table_args__ = (
        CheckConstraint("outcome IN ('success', 'denied')", name="ck_authentication_logs_outcome"),
        Index("ix_authentication_logs_subject_time", "idp_issuer", "idp_subject", "occurred_at"),
        Index("ix_authentication_logs_employee_time", "employee_id", "occurred_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    employee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("employees.id", ondelete="SET NULL"))
    idp_issuer: Mapped[str] = mapped_column(String(512), nullable=False)
    idp_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    username: Mapped[str | None] = mapped_column(String(255))
    client_ip: Mapped[str | None] = mapped_column(String(45))
    authentication_method: Mapped[str] = mapped_column(String(255), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(80))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (CheckConstraint("status IN ('enrolled', 'revoked', 'quarantined')", name="ck_devices_status"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    owner_employee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("employees.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="enrolled", server_default="enrolled")
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EmployeeSession(Base):
    __tablename__ = "employee_sessions"
    __table_args__ = (
        UniqueConstraint("idp_issuer", "idp_subject", "start_request_key", name="uq_session_start_request"),
        CheckConstraint("status IN ('active', 'terminated')", name="ck_employee_sessions_status"),
        Index("ix_employee_sessions_employee_status", "employee_id", "status"),
        Index("ix_employee_sessions_subject_status", "idp_issuer", "idp_subject", "status"),
        Index("ix_employee_sessions_login_at", "login_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    employee_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("employees.id", ondelete="RESTRICT"), nullable=False)
    idp_issuer: Mapped[str] = mapped_column(String(512), nullable=False)
    idp_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    start_request_key: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    authentication_method: Mapped[str] = mapped_column(String(255), nullable=False)
    client_ip: Mapped[str | None] = mapped_column(String(45))
    login_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    logout_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active", server_default="active")
    termination_reason: Mapped[str | None] = mapped_column(String(80))


class EndpointEvent(Base):
    __tablename__ = "endpoint_events"
    __table_args__ = (
        UniqueConstraint("device_id", "source_event_id", name="uq_endpoint_source_event"),
        Index("ix_endpoint_events_received_at", "received_at"),
        Index("ix_endpoint_events_employee_time", "employee_id", "occurred_at"),
        Index("ix_endpoint_events_device_time", "device_id", "occurred_at"),
        Index("ix_endpoint_events_type_time", "event_type", "occurred_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source_event_id: Mapped[str] = mapped_column(String(160), nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    employee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("employees.id", ondelete="SET NULL"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)


class FileClassification(Base):
    __tablename__ = "file_classifications"
    __table_args__ = (
        UniqueConstraint("device_id", "resource_key", name="uq_file_classification_device_resource"),
        CheckConstraint(
            "classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'HIGHLY_CONFIDENTIAL')",
            name="ck_file_classifications_value",
        ),
        CheckConstraint("sha256 IS NULL OR sha256 ~ '^[0-9a-fA-F]{64}$'", name="ck_file_classifications_sha256"),
        Index("ix_file_classifications_classification", "classification"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False)
    resource_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    sha256: Mapped[str | None] = mapped_column(String(64))
    classification: Mapped[str] = mapped_column(String(24), nullable=False)
    created_by_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class DlpPolicy(Base):
    __tablename__ = "dlp_policies"
    __table_args__ = (
        CheckConstraint(
            "classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'HIGHLY_CONFIDENTIAL')",
            name="ck_dlp_policies_classification",
        ),
        CheckConstraint("channel IN ('USB', 'CLOUD', 'EMAIL', 'EXTERNAL_SHARE', 'OTHER')", name="ck_dlp_policies_channel"),
        CheckConstraint("action IN ('ALLOW', 'REQUIRE_APPROVAL', 'DENY')", name="ck_dlp_policies_action"),
        CheckConstraint("priority BETWEEN -100000 AND 100000", name="ck_dlp_policies_priority"),
        Index("ix_dlp_policies_match", "classification", "channel", "enabled", "priority"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(160), unique=True, nullable=False)
    classification: Mapped[str] = mapped_column(String(24), nullable=False)
    channel: Mapped[str] = mapped_column(String(24), nullable=False)
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    destination: Mapped[str | None] = mapped_column(String(512))
    approved_destination_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    created_by_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_by_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ApprovedDestination(Base):
    __tablename__ = "approved_destinations"
    __table_args__ = (
        UniqueConstraint("channel", "destination_key", name="uq_approved_destination_channel_key"),
        CheckConstraint("channel IN ('USB', 'CLOUD', 'EMAIL', 'EXTERNAL_SHARE', 'OTHER')", name="ck_approved_destinations_channel"),
        Index("ix_approved_destinations_enabled", "enabled", "expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    channel: Mapped[str] = mapped_column(String(24), nullable=False)
    destination_key: Mapped[str] = mapped_column(String(512), nullable=False)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    approved_by_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FileSharingEvent(Base):
    __tablename__ = "file_sharing_events"
    __table_args__ = (
        UniqueConstraint("device_id", "source_request_id", name="uq_file_sharing_source_request"),
        CheckConstraint(
            "classification IS NULL OR classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'HIGHLY_CONFIDENTIAL')",
            name="ck_file_sharing_events_classification",
        ),
        CheckConstraint("channel IN ('USB', 'CLOUD', 'EMAIL', 'EXTERNAL_SHARE', 'OTHER')", name="ck_file_sharing_events_channel"),
        CheckConstraint("decision IN ('ALLOW', 'REQUIRE_APPROVAL', 'DENY')", name="ck_file_sharing_events_decision"),
        CheckConstraint("enforcement_status = 'NOT_ENFORCED'", name="ck_file_sharing_events_enforcement_status"),
        Index("ix_file_sharing_events_time", "evaluated_at"),
        Index("ix_file_sharing_events_device_time", "device_id", "evaluated_at"),
        Index("ix_file_sharing_events_classification_time", "classification", "evaluated_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source_request_id: Mapped[str] = mapped_column(String(160), nullable=False)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False)
    employee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("employees.id", ondelete="SET NULL"))
    resource_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    classification: Mapped[str | None] = mapped_column(String(24))
    channel: Mapped[str] = mapped_column(String(24), nullable=False)
    destination_key: Mapped[str] = mapped_column(String(512), nullable=False)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("dlp_policies.id", ondelete="SET NULL"))
    approval_request_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey(
            "sharing_approval_requests.id",
            name="fk_file_sharing_approval_request",
            ondelete="SET NULL",
            use_alter=True,
            deferrable=True,
            initially="DEFERRED",
        )
    )
    assessment_type: Mapped[str] = mapped_column(String(32), nullable=False, default="pre_transfer_evaluation", server_default="pre_transfer_evaluation")
    decision: Mapped[str] = mapped_column(String(24), nullable=False)
    reason: Mapped[str] = mapped_column(String(512), nullable=False)
    enforcement_status: Mapped[str] = mapped_column(String(24), nullable=False, default="NOT_ENFORCED", server_default="NOT_ENFORCED")
    request_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SharingApprovalRequest(Base):
    __tablename__ = "sharing_approval_requests"
    __table_args__ = (
        UniqueConstraint("sharing_event_id", name="uq_sharing_approval_event"),
        CheckConstraint("status IN ('pending', 'approved', 'denied', 'expired')", name="ck_sharing_approval_status"),
        Index("ix_sharing_approval_status_time", "status", "requested_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sharing_event_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("file_sharing_events.id", ondelete="RESTRICT"), nullable=False)
    requester_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", server_default="pending")
    justification: Mapped[str | None] = mapped_column(String(1000))
    reviewer_subject: Mapped[str | None] = mapped_column(String(255))
    decision_reason: Mapped[str | None] = mapped_column(String(500))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    __table_args__ = (
        CheckConstraint("risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name="ck_security_alerts_risk"),
        CheckConstraint("status IN ('open', 'investigating', 'resolved')", name="ck_security_alerts_status"),
        Index("ix_security_alerts_status_time", "status", "occurred_at"),
        Index("ix_security_alerts_device_time", "device_id", "occurred_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_type: Mapped[str] = mapped_column(String(100), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    employee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("employees.id", ondelete="SET NULL"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False)
    sharing_event_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("file_sharing_events.id", ondelete="SET NULL"))
    description: Mapped[str] = mapped_column(String(512), nullable=False)
    recommended_response: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", server_default="open")
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ForensicCase(Base):
    __tablename__ = "forensic_cases"
    __table_args__ = (
        CheckConstraint("status IN ('open', 'investigating', 'closed')", name="ck_forensic_cases_status"),
        CheckConstraint("severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name="ck_forensic_cases_severity"),
        Index("ix_forensic_cases_status_created", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_number: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(String(2000), nullable=False, default="", server_default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", server_default="open")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="MEDIUM", server_default="MEDIUM")
    created_by_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ForensicCaseAssignment(Base):
    __tablename__ = "forensic_case_assignments"
    __table_args__ = (
        UniqueConstraint("case_id", "employee_id", name="uq_forensic_case_assignment"),
        Index("ix_forensic_case_assignments_employee_active", "employee_id", "revoked_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("forensic_cases.id", ondelete="RESTRICT"), nullable=False)
    employee_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("employees.id", ondelete="RESTRICT"), nullable=False)
    assigned_by_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ForensicEvidence(Base):
    __tablename__ = "forensic_evidence"
    __table_args__ = (
        CheckConstraint(
            "evidence_type IN ('endpoint_event_snapshot', 'file_reference', 'other_reference')",
            name="ck_forensic_evidence_type",
        ),
        CheckConstraint(
            "integrity_scope IN ('manifest_only', 'reference_only')",
            name="ck_forensic_evidence_integrity_scope",
        ),
        CheckConstraint(
            "original_file_sha256 IS NULL OR original_file_sha256 ~ '^[0-9a-fA-F]{64}$'",
            name="ck_forensic_evidence_original_hash",
        ),
        CheckConstraint("manifest_sha256 ~ '^[0-9a-f]{64}$'", name="ck_forensic_evidence_manifest_hash"),
        Index("ix_forensic_evidence_case_collected", "case_id", "collected_at"),
        Index("ix_forensic_evidence_device_collected", "source_device_id", "collected_at"),
        Index("ix_forensic_evidence_event", "source_event_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("forensic_cases.id", ondelete="RESTRICT"), nullable=False)
    source_event_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("endpoint_events.id", ondelete="RESTRICT"))
    source_device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False)
    employee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("employees.id", ondelete="SET NULL"))
    evidence_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_reference: Mapped[str] = mapped_column(String(1024), nullable=False)
    original_file_sha256: Mapped[str | None] = mapped_column(String(64))
    manifest: Mapped[dict] = mapped_column(JSONB, nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    integrity_scope: Mapped[str] = mapped_column(String(24), nullable=False)
    collected_by_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    original_occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EvidenceCustodyEntry(Base):
    __tablename__ = "evidence_chain_of_custody"
    __table_args__ = (
        UniqueConstraint("evidence_id", "sequence", name="uq_evidence_custody_sequence"),
        UniqueConstraint("entry_hash", name="uq_evidence_custody_hash"),
        CheckConstraint("sequence >= 1", name="ck_evidence_custody_sequence"),
        CheckConstraint("previous_hash ~ '^[0-9a-f]{64}$'", name="ck_evidence_custody_previous_hash"),
        CheckConstraint("entry_hash ~ '^[0-9a-f]{64}$'", name="ck_evidence_custody_entry_hash"),
        Index("ix_evidence_custody_evidence_time", "evidence_id", "occurred_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("forensic_evidence.id", ondelete="RESTRICT"), nullable=False)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)


class AuditChainHead(Base):
    __tablename__ = "audit_chain_head"
    __table_args__ = (CheckConstraint("id = 1", name="ck_audit_chain_head_singleton"),)

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class AuditChainEntry(Base):
    __tablename__ = "audit_chain_entries"
    __table_args__ = (Index("ix_audit_chain_entries_occurred_at", "occurred_at"),)

    sequence: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_subject: Mapped[str | None] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
