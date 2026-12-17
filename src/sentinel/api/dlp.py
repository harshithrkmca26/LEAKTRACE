"""Persisted DLP policies, transfer assessments, destinations, and approval review."""

from datetime import datetime, timedelta, timezone
import hashlib
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from sentinel.db import get_db
from sentinel.dlp import (
    Classification,
    DlpAction,
    DlpDecision,
    DlpRule,
    SharingChannel,
    evaluate_transfer,
    normalize_destination,
    normalize_resource_key,
)
from sentinel.models import (
    ApprovedDestination,
    Device,
    DlpPolicy,
    FileClassification,
    FileSharingEvent,
    SecurityAlert,
    SharingApprovalRequest,
)
from sentinel.security import require_device_writer
from sentinel.services.audit import append_audit_entry
from sentinel.session_access import require_active_session_role

router = APIRouter(prefix="/dlp", tags=["data loss prevention"])


class FileClassificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    resource_key: str = Field(min_length=4, max_length=1024)
    classification: Classification
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")


class DlpPolicyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    classification: Classification
    channel: SharingChannel
    action: DlpAction
    priority: int = Field(default=0, ge=-100000, le=100000)
    destination: str | None = Field(default=None, max_length=512)
    approved_destination_required: bool = False
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def trim_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("policy name is required")
        return value


class ApprovedDestinationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: SharingChannel
    destination: str = Field(min_length=1, max_length=512)
    display_name: str = Field(min_length=1, max_length=160)
    expires_at: datetime | None = None

    @field_validator("display_name")
    @classmethod
    def trim_display_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("display_name is required")
        return value

    @field_validator("expires_at")
    @classmethod
    def expiry_has_timezone(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("expires_at must include a timezone")
        if value is not None and value <= datetime.now(timezone.utc):
            raise ValueError("expires_at must be in the future")
        return value


class EvaluationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_request_id: str = Field(min_length=1, max_length=160)
    resource_key: str = Field(min_length=4, max_length=1024)
    channel: SharingChannel
    destination: str = Field(min_length=1, max_length=512)
    approval_id: uuid.UUID | None = None
    justification: str | None = Field(default=None, max_length=1000)

    @field_validator("source_request_id")
    @classmethod
    def trim_source_request_id(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(char) < 32 for char in value):
            raise ValueError("source_request_id must contain printable characters")
        return value

    @field_validator("justification")
    @classmethod
    def trim_justification(cls, value: str | None) -> str | None:
        value = value.strip() if value else None
        return value or None


class ApprovalDecisionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: str = Field(pattern=r"^(approved|denied)$")
    reason: str = Field(min_length=3, max_length=500)

    @field_validator("reason")
    @classmethod
    def reason_must_contain_text(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 3:
            raise ValueError("reason must contain at least 3 non-whitespace characters")
        return value


def _uuid_claim(claims: dict[str, Any]) -> uuid.UUID:
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject or len(subject) > 255:
        raise HTTPException(status_code=403, detail="Token has no valid subject identity")
    try:
        return uuid.UUID(claims.get("device_id", ""))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=403, detail="Token has no valid device identity") from exc


def _normalize_path(value: str) -> str:
    try:
        return normalize_resource_key(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _normalize_destination(value: str) -> str:
    try:
        return normalize_destination(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _policy_view(row: DlpPolicy) -> dict[str, Any]:
    return {
        "policy_id": str(row.id),
        "name": row.name,
        "classification": row.classification,
        "channel": row.channel,
        "action": row.action,
        "priority": row.priority,
        "destination": row.destination,
        "approved_destination_required": row.approved_destination_required,
        "enabled": row.enabled,
        "created_by": row.created_by_subject,
        "updated_by": row.updated_by_subject,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def _approval_view(row: SharingApprovalRequest, event: FileSharingEvent) -> dict[str, Any]:
    return {
        "approval_id": str(row.id),
        "sharing_event_id": str(event.id),
        "device_id": str(event.device_id),
        "resource_key": event.resource_key,
        "classification": event.classification,
        "channel": event.channel,
        "destination": event.destination_key,
        "status": row.status,
        "requester_subject": row.requester_subject,
        "justification": row.justification,
        "requested_at": row.requested_at.isoformat() if row.requested_at else None,
        "expires_at": row.expires_at.isoformat(),
        "reviewer_subject": row.reviewer_subject,
        "reviewed_at": row.reviewed_at.isoformat() if row.reviewed_at else None,
        "decision_reason": row.decision_reason,
    }


def _evaluation_view(
    event: FileSharingEvent,
    approval: SharingApprovalRequest | None,
    *,
    status_value: str = "evaluated",
) -> dict[str, Any]:
    return {
        "evaluation_id": str(event.id),
        "status": status_value,
        "assessment_type": event.assessment_type,
        "classification": event.classification,
        "channel": event.channel,
        "destination": event.destination_key,
        "decision": event.decision,
        "reason": event.reason,
        "policy_id": str(event.policy_id) if event.policy_id else None,
        "approval_request_id": str(approval.id) if approval else None,
        "enforcement_status": event.enforcement_status,
        "evaluated_at": event.evaluated_at.isoformat() if event.evaluated_at else None,
    }


@router.put("/classifications/{device_id}")
def assign_classification(
    device_id: uuid.UUID,
    body: FileClassificationInput,
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    resource_key = _normalize_path(body.resource_key)
    with db.begin():
        device = db.get(Device, device_id)
        if device is None or device.status != "enrolled":
            raise HTTPException(status_code=404, detail="Enrolled device not found")
        row = db.execute(
            select(FileClassification)
            .where(FileClassification.device_id == device_id, FileClassification.resource_key == resource_key)
            .with_for_update()
        ).scalar_one_or_none()
        old_classification = row.classification if row else None
        if row is None:
            row = FileClassification(
                device_id=device_id,
                resource_key=resource_key,
                sha256=body.sha256.lower() if body.sha256 else None,
                classification=body.classification.value,
                created_by_subject=claims["sub"],
            )
            db.add(row)
        else:
            row.sha256 = body.sha256.lower() if body.sha256 else None
            row.classification = body.classification.value
            row.updated_at = datetime.now(timezone.utc)
        db.flush()
        append_audit_entry(
            db,
            actor_subject=claims["sub"],
            action="dlp.file_classification.assigned",
            payload={
                "classification_id": str(row.id),
                "device_id": str(device_id),
                "resource_key_sha256": hashlib.sha256(resource_key.encode("utf-8")).hexdigest(),
                "previous_classification": old_classification,
                "classification": body.classification.value,
            },
        )
        result = {
            "classification_id": str(row.id),
            "device_id": str(device_id),
            "resource_key": row.resource_key,
            "sha256": row.sha256,
            "classification": row.classification,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        }
    return result


@router.get("/classifications/{device_id}")
def list_classifications(
    device_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(FileClassification)
        .where(FileClassification.device_id == device_id)
        .order_by(FileClassification.resource_key)
        .limit(limit)
    ).scalars().all()
    return [
        {
            "classification_id": str(row.id),
            "device_id": str(row.device_id),
            "resource_key": row.resource_key,
            "sha256": row.sha256,
            "classification": row.classification,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        }
        for row in rows
    ]


@router.get("/policies")
def list_policies(
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(select(DlpPolicy).order_by(DlpPolicy.priority.desc(), DlpPolicy.name)).scalars().all()
    return [_policy_view(row) for row in rows]


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_policy(
    body: DlpPolicyInput,
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    destination = _normalize_destination(body.destination) if body.destination else None
    with db.begin():
        if db.execute(select(DlpPolicy.id).where(DlpPolicy.name == body.name)).scalar_one_or_none():
            raise HTTPException(status_code=409, detail="Policy name already exists")
        row = DlpPolicy(
            name=body.name,
            classification=body.classification.value,
            channel=body.channel.value,
            action=body.action.value,
            priority=body.priority,
            destination=destination,
            approved_destination_required=body.approved_destination_required,
            enabled=body.enabled,
            created_by_subject=claims["sub"],
            updated_by_subject=claims["sub"],
        )
        db.add(row)
        db.flush()
        append_audit_entry(
            db,
            actor_subject=claims["sub"],
            action="dlp.policy.created",
            payload={"policy_id": str(row.id), "name": row.name, "classification": row.classification,
                     "channel": row.channel, "action": row.action, "priority": row.priority,
                     "destination_sha256": hashlib.sha256(destination.encode("utf-8")).hexdigest() if destination else None,
                     "approved_destination_required": row.approved_destination_required, "enabled": row.enabled},
        )
        result = _policy_view(row)
    return result


@router.put("/policies/{policy_id}")
def update_policy(
    policy_id: uuid.UUID,
    body: DlpPolicyInput,
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    destination = _normalize_destination(body.destination) if body.destination else None
    with db.begin():
        row = db.execute(select(DlpPolicy).where(DlpPolicy.id == policy_id).with_for_update()).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="DLP policy not found")
        conflicting_name = db.execute(
            select(DlpPolicy.id).where(DlpPolicy.name == body.name, DlpPolicy.id != policy_id)
        ).scalar_one_or_none()
        if conflicting_name:
            raise HTTPException(status_code=409, detail="Policy name already exists")
        previous = {
            "classification": row.classification,
            "channel": row.channel,
            "action": row.action,
            "priority": row.priority,
            "destination_sha256": hashlib.sha256(row.destination.encode("utf-8")).hexdigest() if row.destination else None,
            "approved_destination_required": row.approved_destination_required,
            "enabled": row.enabled,
        }
        row.name = body.name
        row.classification = body.classification.value
        row.channel = body.channel.value
        row.action = body.action.value
        row.priority = body.priority
        row.destination = destination
        row.approved_destination_required = body.approved_destination_required
        row.enabled = body.enabled
        row.updated_by_subject = claims["sub"]
        row.updated_at = datetime.now(timezone.utc)
        append_audit_entry(
            db,
            actor_subject=claims["sub"],
            action="dlp.policy.updated",
            payload={"policy_id": str(policy_id), "previous": previous,
                     "classification": row.classification, "channel": row.channel,
                     "action": row.action, "priority": row.priority,
                     "destination_sha256": hashlib.sha256(destination.encode("utf-8")).hexdigest() if destination else None,
                     "approved_destination_required": row.approved_destination_required, "enabled": row.enabled},
        )
        result = _policy_view(row)
    return result


@router.get("/destinations")
def list_approved_destinations(
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(ApprovedDestination).order_by(ApprovedDestination.channel, ApprovedDestination.destination_key)
    ).scalars().all()
    return [
        {"destination_id": str(row.id), "channel": row.channel, "destination": row.destination_key,
         "display_name": row.display_name, "enabled": row.enabled,
         "approved_by": row.approved_by_subject,
         "created_at": row.created_at.isoformat() if row.created_at else None,
         "expires_at": row.expires_at.isoformat() if row.expires_at else None}
        for row in rows
    ]


@router.post("/destinations", status_code=status.HTTP_201_CREATED)
def create_approved_destination(
    body: ApprovedDestinationInput,
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    destination = _normalize_destination(body.destination)
    display_name = body.display_name.strip()
    with db.begin():
        existing = db.execute(
            select(ApprovedDestination.id).where(
                ApprovedDestination.channel == body.channel.value,
                ApprovedDestination.destination_key == destination,
            )
        ).scalar_one_or_none()
        if existing:
            raise HTTPException(status_code=409, detail="Destination is already registered")
        row = ApprovedDestination(
            channel=body.channel.value,
            destination_key=destination,
            display_name=display_name,
            approved_by_subject=claims["sub"],
            expires_at=body.expires_at,
        )
        db.add(row)
        db.flush()
        append_audit_entry(
            db,
            actor_subject=claims["sub"],
            action="dlp.destination.approved",
            payload={"destination_id": str(row.id), "channel": row.channel,
                     "destination_sha256": hashlib.sha256(destination.encode("utf-8")).hexdigest()},
        )
        result = {"destination_id": str(row.id), "channel": row.channel,
                  "destination": row.destination_key, "display_name": row.display_name,
                  "expires_at": row.expires_at.isoformat() if row.expires_at else None}
    return result


@router.post("/destinations/{destination_id}/disable")
def disable_approved_destination(
    destination_id: uuid.UUID,
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    with db.begin():
        row = db.execute(
            select(ApprovedDestination).where(ApprovedDestination.id == destination_id).with_for_update()
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Approved destination not found")
        if row.enabled:
            row.enabled = False
            append_audit_entry(
                db,
                actor_subject=claims["sub"],
                action="dlp.destination.disabled",
                payload={"destination_id": str(row.id), "channel": row.channel},
            )
    return {"destination_id": str(destination_id), "status": "disabled"}


def _approval_for_event(db: Session, event_id: uuid.UUID) -> SharingApprovalRequest | None:
    return db.execute(
        select(SharingApprovalRequest).where(SharingApprovalRequest.sharing_event_id == event_id)
    ).scalar_one_or_none()


@router.post("/evaluations")
def evaluate_dlp_request(
    body: EvaluationInput,
    claims: dict = Depends(require_device_writer),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device_id = _uuid_claim(claims)
    resource_key = _normalize_path(body.resource_key)
    destination = _normalize_destination(body.destination)
    now = datetime.now(timezone.utc)
    response: dict[str, Any] | None = None
    duplicate = False

    with db.begin():
        device = db.get(Device, device_id)
        if device is None or device.status != "enrolled":
            raise HTTPException(status_code=403, detail="Device is not enrolled")
        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:request_key, 1397048148))"),
            {"request_key": f"{device_id}:{body.source_request_id}"},
        )
        previous = db.execute(
            select(FileSharingEvent).where(
                FileSharingEvent.device_id == device_id,
                FileSharingEvent.source_request_id == body.source_request_id,
            )
        ).scalar_one_or_none()
        if previous is not None:
            same_request = (
                previous.resource_key == resource_key
                and previous.channel == body.channel.value
                and previous.destination_key == destination
                and previous.request_subject == claims["sub"]
            )
            if not same_request:
                raise HTTPException(status_code=409, detail="DLP request ID was reused for different data")
            response = _evaluation_view(previous, _approval_for_event(db, previous.id), status_value="already_received")
            duplicate = True
        else:
            classification_row = db.execute(
                select(FileClassification).where(
                    FileClassification.device_id == device_id,
                    FileClassification.resource_key == resource_key,
                )
            ).scalar_one_or_none()
            classification_value = classification_row.classification if classification_row else None
            selected_policy_id: uuid.UUID | None = None
            approval_request_id: uuid.UUID | None = None
            create_approval = False
            if classification_row is None:
                decision = DlpDecision(
                    DlpAction.DENY,
                    None,
                    "Resource is not classified; the request is denied by the fail-closed policy.",
                )
            else:
                policies = db.execute(
                    select(DlpPolicy).where(
                        DlpPolicy.classification == classification_value,
                        DlpPolicy.channel == body.channel.value,
                        DlpPolicy.enabled.is_(True),
                    )
                ).scalars().all()
                rules = [
                    DlpRule(
                        rule_id=str(policy.id),
                        classification=Classification(policy.classification),
                        channel=SharingChannel(policy.channel),
                        action=DlpAction(policy.action),
                        priority=policy.priority,
                        destination=policy.destination,
                        approved_destination_required=policy.approved_destination_required,
                        enabled=policy.enabled,
                    )
                    for policy in policies
                ]
                approved = db.execute(
                    select(ApprovedDestination.destination_key).where(
                        ApprovedDestination.channel == body.channel.value,
                        ApprovedDestination.enabled.is_(True),
                        or_(ApprovedDestination.expires_at.is_(None), ApprovedDestination.expires_at > now),
                    )
                ).scalars().all()
                decision = evaluate_transfer(
                    classification=Classification(classification_value),
                    channel=body.channel,
                    destination=destination,
                    rules=rules,
                    approved_destinations=approved,
                )
                selected_policy_id = uuid.UUID(decision.rule_id) if decision.rule_id else None

            if body.approval_id is not None and decision.action == DlpAction.REQUIRE_APPROVAL:
                approval = db.execute(
                    select(SharingApprovalRequest, FileSharingEvent)
                    .join(FileSharingEvent, FileSharingEvent.id == SharingApprovalRequest.sharing_event_id)
                    .where(SharingApprovalRequest.id == body.approval_id)
                    .with_for_update(of=SharingApprovalRequest)
                ).one_or_none()
                if approval is None:
                    decision = DlpDecision(DlpAction.DENY, None, "Approval request was not found.")
                else:
                    approval_row, approved_event = approval
                    exact_match = (
                        approved_event.device_id == device_id
                        and approved_event.resource_key == resource_key
                        and approved_event.classification == classification_value
                        and approved_event.channel == body.channel.value
                        and approved_event.destination_key == destination
                        and approved_event.policy_id == selected_policy_id
                    )
                    if not exact_match:
                        decision = DlpDecision(DlpAction.DENY, None, "Approval does not match this resource, destination, or current policy.")
                    elif approval_row.expires_at <= now:
                        if approval_row.status == "pending":
                            approval_row.status = "expired"
                            approval_row.reviewed_at = now
                            approval_row.reviewer_subject = "sentinel-expiry-service"
                            approval_row.decision_reason = "Request expired before use."
                            append_audit_entry(
                                db,
                                actor_subject="sentinel-expiry-service",
                                action="dlp.approval.expired",
                                payload={"approval_id": str(approval_row.id), "sharing_event_id": str(approval_row.sharing_event_id)},
                            )
                        decision = DlpDecision(DlpAction.DENY, None, "Approval request has expired.")
                    elif approval_row.status == "approved":
                        decision = DlpDecision(DlpAction.ALLOW, str(approved_event.policy_id) if approved_event.policy_id else None,
                                               "A matching approval is recorded; the transfer itself has not been enforced.")
                        selected_policy_id = approved_event.policy_id
                        approval_request_id = approval_row.id
                    elif approval_row.status == "pending":
                        decision = DlpDecision(DlpAction.REQUIRE_APPROVAL, str(approved_event.policy_id) if approved_event.policy_id else None,
                                               "The matching approval request is still pending.")
                        approval_request_id = approval_row.id
                    else:
                        decision = DlpDecision(DlpAction.DENY, None, f"The approval request is {approval_row.status}.")
                        approval_request_id = approval_row.id
            elif decision.action == DlpAction.REQUIRE_APPROVAL:
                approval_request_id = uuid.uuid4()
                create_approval = True

            event_id = uuid.uuid4()
            event = FileSharingEvent(
                id=event_id,
                source_request_id=body.source_request_id,
                device_id=device_id,
                resource_key=resource_key,
                classification=classification_value,
                channel=body.channel.value,
                destination_key=destination,
                policy_id=selected_policy_id,
                approval_request_id=approval_request_id,
                assessment_type="pre_transfer_evaluation",
                decision=decision.action.value,
                reason=decision.reason[:512],
                enforcement_status="NOT_ENFORCED",
                request_subject=claims["sub"],
            )
            db.add(event)
            db.flush()

            approval_row = None
            if create_approval and approval_request_id:
                approval_row = SharingApprovalRequest(
                    id=approval_request_id,
                    sharing_event_id=event_id,
                    requester_subject=claims["sub"],
                    status="pending",
                    justification=body.justification.strip()[:1000] if body.justification else None,
                    expires_at=now + timedelta(hours=24),
                )
                db.add(approval_row)
                db.flush()
            elif approval_request_id:
                approval_row = db.get(SharingApprovalRequest, approval_request_id)

            if decision.action == DlpAction.DENY:
                risk = {
                    "PUBLIC": "LOW",
                    "INTERNAL": "MEDIUM",
                    "CONFIDENTIAL": "HIGH",
                    "HIGHLY_CONFIDENTIAL": "CRITICAL",
                }.get(classification_value, "HIGH")
                db.add(
                    SecurityAlert(
                        alert_type="dlp.policy_denied",
                        risk_level=risk,
                        device_id=device_id,
                        sharing_event_id=event_id,
                        description=f"DLP evaluation denied a {classification_value or 'unclassified'} transfer request.",
                        recommended_response="Review the applicable policy and verify the request with the device owner.",
                    )
                )
            append_audit_entry(
                db,
                actor_subject=claims["sub"],
                action="dlp.transfer.evaluated",
                payload={
                    "evaluation_id": str(event_id),
                    "device_id": str(device_id),
                    "source_request_id": body.source_request_id,
                    "classification": classification_value,
                    "channel": body.channel.value,
                    "destination_sha256": hashlib.sha256(destination.encode("utf-8")).hexdigest(),
                    "resource_key_sha256": hashlib.sha256(resource_key.encode("utf-8")).hexdigest(),
                    "policy_id": str(selected_policy_id) if selected_policy_id else None,
                    "approval_id": str(approval_request_id) if approval_request_id else None,
                    "decision": decision.action.value,
                    "enforcement_status": "NOT_ENFORCED",
                },
            )
            response = _evaluation_view(event, approval_row)

    if response is None:
        raise HTTPException(status_code=500, detail="DLP evaluation could not be recorded")
    return JSONResponse(status_code=200, content=response) if duplicate else response


@router.get("/approvals/pending")
def list_pending_approvals(
    limit: int = Query(default=100, ge=1, le=500),
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(SharingApprovalRequest, FileSharingEvent)
        .join(FileSharingEvent, FileSharingEvent.id == SharingApprovalRequest.sharing_event_id)
        .where(SharingApprovalRequest.status == "pending")
        .order_by(SharingApprovalRequest.requested_at.asc())
        .limit(limit)
    ).all()
    return [_approval_view(approval, event) for approval, event in rows]


@router.post("/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: uuid.UUID,
    body: ApprovalDecisionInput,
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    with db.begin():
        row = db.execute(
            select(SharingApprovalRequest).where(SharingApprovalRequest.id == approval_id).with_for_update()
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Approval request not found")
        event = db.get(FileSharingEvent, row.sharing_event_id)
        now = datetime.now(timezone.utc)
        if row.status != "pending":
            raise HTTPException(status_code=409, detail=f"Approval request is already {row.status}")
        if row.expires_at <= now:
            row.status = "expired"
            row.reviewed_at = now
            row.reviewer_subject = claims["sub"]
            row.decision_reason = "Request expired before review."
            append_audit_entry(
                db,
                actor_subject=claims["sub"],
                action="dlp.approval.expired",
                payload={"approval_id": str(approval_id), "sharing_event_id": str(row.sharing_event_id)},
            )
            result = {"approval_id": str(approval_id), "status": "expired"}
        else:
            row.status = body.decision
            row.reviewed_at = now
            row.reviewer_subject = claims["sub"]
            row.decision_reason = body.reason.strip()
            append_audit_entry(
                db,
                actor_subject=claims["sub"],
                action=f"dlp.approval.{body.decision}",
                payload={
                    "approval_id": str(approval_id),
                    "sharing_event_id": str(row.sharing_event_id),
                    "device_id": str(event.device_id),
                    "reason": body.reason.strip(),
                },
            )
            result = {"approval_id": str(approval_id), "status": row.status,
                      "reviewed_at": now.isoformat(), "reviewer_subject": row.reviewer_subject}
    return result


@router.get("/alerts")
def list_dlp_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(SecurityAlert)
        .where(SecurityAlert.alert_type == "dlp.policy_denied")
        .order_by(SecurityAlert.occurred_at.desc())
        .limit(limit)
    ).scalars().all()
    return [
        {"alert_id": str(row.id), "risk_level": row.risk_level, "device_id": str(row.device_id),
         "sharing_event_id": str(row.sharing_event_id) if row.sharing_event_id else None,
         "description": row.description, "recommended_response": row.recommended_response,
         "status": row.status, "occurred_at": row.occurred_at.isoformat() if row.occurred_at else None}
        for row in rows
    ]
