"""Scoped forensic case and evidence APIs with immutable manifests and custody records."""

from datetime import datetime, timezone
import hashlib
import json
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinel.audit_chain import ZERO_HASH
from sentinel.db import get_db
from sentinel.forensics import hash_custody_entry, hash_manifest, verify_custody_chain
from sentinel.models import (
    Device,
    DomainAccount,
    Employee,
    EndpointEvent,
    EvidenceCustodyEntry,
    ForensicCase,
    ForensicCaseAssignment,
    ForensicEvidence,
)
from sentinel.session_access import require_active_session_role
from sentinel.services.audit import append_audit_entry

router = APIRouter(prefix="/forensics", tags=["digital forensics"])
_forensic_actor = require_active_session_role(
    "security_admin", "forensic_investigator", audit_denied_action="forensics.access.denied"
)
_forensic_admin = require_active_session_role("security_admin", audit_denied_action="forensics.access.denied")


class CaseCreateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "MEDIUM"
    assigned_investigator_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)

    @field_validator("title")
    @classmethod
    def title_has_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("title is required")
        return value

    @field_validator("description")
    @classmethod
    def trim_description(cls, value: str) -> str:
        return value.strip()

    @field_validator("assigned_investigator_ids")
    @classmethod
    def unique_assignments(cls, value: list[uuid.UUID]) -> list[uuid.UUID]:
        if len(value) != len(set(value)):
            raise ValueError("investigator IDs must be unique")
        return value


class CaseStatusInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "investigating", "closed"]


class CaseAssignmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    employee_id: uuid.UUID


class EvidenceCreateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_type: Literal["endpoint_event_snapshot", "file_reference", "other_reference"]
    source_event_id: uuid.UUID | None = None
    device_id: uuid.UUID | None = None
    employee_id: uuid.UUID | None = None
    source_reference: str | None = Field(default=None, max_length=1024)
    original_file_sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_reference")
    @classmethod
    def clean_reference(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or any(not char.isprintable() for char in value):
            raise ValueError("source_reference must contain printable characters")
        return value

    @field_validator("metadata")
    @classmethod
    def bound_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata must be valid JSON") from exc
        if len(encoded) > 32 * 1024:
            raise ValueError("metadata exceeds 32 KiB")
        return value


def _roles(claims: dict[str, Any]) -> set[str]:
    values = claims.get("roles", [])
    if isinstance(values, str):
        values = [values]
    return {value for value in values if isinstance(value, str)} if isinstance(values, list) else set()


def _is_admin(claims: dict[str, Any]) -> bool:
    return "security_admin" in _roles(claims)


def _actor(claims: dict[str, Any]) -> str:
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject or len(subject) > 255:
        raise HTTPException(status_code=403, detail="Token has no valid subject identity")
    return subject


def _employee_for_claims(db: Session, claims: dict[str, Any]) -> Employee | None:
    issuer = claims.get("iss")
    subject = claims.get("sub")
    if not isinstance(issuer, str) or not isinstance(subject, str):
        return None
    return db.execute(
        select(Employee)
        .join(DomainAccount, DomainAccount.employee_id == Employee.id)
        .where(DomainAccount.issuer == issuer, DomainAccount.subject == subject, Employee.active.is_(True))
    ).scalar_one_or_none()


def _case_access(db: Session, case_id: uuid.UUID, claims: dict[str, Any]) -> bool:
    if _is_admin(claims):
        return True
    if "forensic_investigator" not in _roles(claims):
        return False
    employee = _employee_for_claims(db, claims)
    if employee is None:
        return False
    return db.execute(
        select(ForensicCaseAssignment.id).where(
            ForensicCaseAssignment.case_id == case_id,
            ForensicCaseAssignment.employee_id == employee.id,
            ForensicCaseAssignment.revoked_at.is_(None),
        )
    ).scalar_one_or_none() is not None


def _case_view(db: Session, row: ForensicCase) -> dict[str, Any]:
    assignment_rows = db.execute(
        select(ForensicCaseAssignment.employee_id).where(
            ForensicCaseAssignment.case_id == row.id,
            ForensicCaseAssignment.revoked_at.is_(None),
        ).order_by(ForensicCaseAssignment.employee_id)
    ).scalars().all()
    return {
        "case_id": str(row.id),
        "case_number": row.case_number,
        "title": row.title,
        "description": row.description,
        "status": row.status,
        "severity": row.severity,
        "assigned_investigator_ids": [str(employee_id) for employee_id in assignment_rows],
        "created_by": row.created_by_subject,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "closed_at": row.closed_at.isoformat() if row.closed_at else None,
    }


def _event_snapshot(row: EndpointEvent) -> dict[str, Any]:
    return {
        "event_id": str(row.id),
        "source_event_id": row.source_event_id,
        "event_type": row.event_type,
        "employee_id": str(row.employee_id) if row.employee_id else None,
        "device_id": str(row.device_id),
        "occurred_at": row.occurred_at.astimezone(timezone.utc).isoformat(),
        "received_at": row.received_at.astimezone(timezone.utc).isoformat() if row.received_at else None,
        "payload": row.payload,
    }


def _evidence_view(row: ForensicEvidence, *, include_manifest: bool = False) -> dict[str, Any]:
    result = {
        "evidence_id": str(row.id),
        "case_id": str(row.case_id),
        "source_event_id": str(row.source_event_id) if row.source_event_id else None,
        "source_device_id": str(row.source_device_id),
        "employee_id": str(row.employee_id) if row.employee_id else None,
        "evidence_type": row.evidence_type,
        "source_reference": row.source_reference,
        "original_file_sha256_claim": row.original_file_sha256,
        "manifest_sha256": row.manifest_sha256,
        "integrity_scope": row.integrity_scope,
        "collected_by": row.collected_by_subject,
        "collected_at": row.collected_at.isoformat() if row.collected_at else None,
        "original_occurred_at": row.original_occurred_at.isoformat() if row.original_occurred_at else None,
        "artifact_bytes_included": False,
    }
    if include_manifest:
        result["manifest"] = row.manifest
    return result


def _custody_view(row: EvidenceCustodyEntry) -> dict[str, Any]:
    return {
        "sequence": row.sequence,
        "previous_hash": row.previous_hash,
        "entry_hash": row.entry_hash,
        "occurred_at": row.occurred_at.isoformat(),
        "actor_subject": row.actor_subject,
        "action": row.action,
        "payload": row.payload,
    }


def _append_custody(
    db: Session,
    *,
    evidence_id: uuid.UUID,
    actor_subject: str,
    action: str,
    payload: dict[str, Any],
) -> EvidenceCustodyEntry:
    db.execute(
        select(ForensicEvidence.id).where(ForensicEvidence.id == evidence_id).with_for_update()
    ).scalar_one()
    previous = db.execute(
        select(EvidenceCustodyEntry)
        .where(EvidenceCustodyEntry.evidence_id == evidence_id)
        .order_by(EvidenceCustodyEntry.sequence.desc())
        .limit(1)
    ).scalar_one_or_none()
    sequence = previous.sequence + 1 if previous else 1
    previous_hash = previous.entry_hash if previous else ZERO_HASH
    occurred_at = datetime.now(timezone.utc)
    linked_payload = {"evidence_id": str(evidence_id), **payload}
    entry_hash = hash_custody_entry(previous_hash, occurred_at, actor_subject, action, {"sequence": sequence, **linked_payload})
    row = EvidenceCustodyEntry(
        evidence_id=evidence_id,
        sequence=sequence,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
        occurred_at=occurred_at,
        actor_subject=actor_subject,
        action=action,
        payload={"sequence": sequence, **linked_payload},
    )
    db.add(row)
    db.flush()
    return row


def _custody_rows(db: Session, evidence_id: uuid.UUID) -> list[EvidenceCustodyEntry]:
    return db.execute(
        select(EvidenceCustodyEntry)
        .where(EvidenceCustodyEntry.evidence_id == evidence_id)
        .order_by(EvidenceCustodyEntry.sequence.asc())
    ).scalars().all()


def _chain_verified(rows: list[EvidenceCustodyEntry]) -> bool:
    return bool(rows) and verify_custody_chain(
        [
            {
                "sequence": row.sequence,
                "previous_hash": row.previous_hash,
                "entry_hash": row.entry_hash,
                "occurred_at": row.occurred_at,
                "actor_subject": row.actor_subject,
                "action": row.action,
                "payload": row.payload,
            }
            for row in rows
        ]
    )


def _manifest_check(db: Session, row: ForensicEvidence) -> tuple[bool, bool | None]:
    try:
        digest_matches = hash_manifest(row.manifest) == row.manifest_sha256
    except (TypeError, ValueError):
        digest_matches = False
    source_event_matches: bool | None = None
    if row.source_event_id is not None:
        event = db.get(EndpointEvent, row.source_event_id)
        source_event_matches = event is not None and row.manifest.get("source_event") == _event_snapshot(event)
    return digest_matches, source_event_matches


def _verify_result(db: Session, row: ForensicEvidence) -> dict[str, Any]:
    manifest_matches, source_event_matches = _manifest_check(db, row)
    custody = _custody_rows(db, row.id)
    chain_matches = _chain_verified(custody)
    reference_only = row.integrity_scope == "reference_only"
    overall = (
        "reference_only"
        if reference_only and manifest_matches and chain_matches
        else "verified_manifest"
        if not reference_only and manifest_matches and source_event_matches is True and chain_matches
        else "integrity_mismatch"
    )
    return {
        "integrity_status": overall,
        "manifest_hash_matches": manifest_matches,
        "source_event_matches_snapshot": source_event_matches,
        "custody_chain_verified": chain_matches,
        "artifact_bytes_verified": False,
    }


def _assign_employee(
    db: Session,
    *,
    case_id: uuid.UUID,
    employee_id: uuid.UUID,
    actor_subject: str,
    now: datetime,
) -> ForensicCaseAssignment:
    employee = db.get(Employee, employee_id)
    domain_account = db.execute(
        select(DomainAccount.id).where(DomainAccount.employee_id == employee_id).limit(1)
    ).scalar_one_or_none()
    if employee is None or not employee.active or domain_account is None:
        raise HTTPException(status_code=422, detail="Investigator must be an active, provisioned employee")
    assignment = db.execute(
        select(ForensicCaseAssignment)
        .where(
            ForensicCaseAssignment.case_id == case_id,
            ForensicCaseAssignment.employee_id == employee_id,
        )
        .with_for_update()
    ).scalar_one_or_none()
    if assignment is None:
        assignment = ForensicCaseAssignment(
            case_id=case_id,
            employee_id=employee_id,
            assigned_by_subject=actor_subject,
        )
        db.add(assignment)
    elif assignment.revoked_at is not None:
        assignment.revoked_at = None
        assignment.assigned_by_subject = actor_subject
        assignment.assigned_at = now
    return assignment


@router.post("/cases", status_code=status.HTTP_201_CREATED)
def create_case(
    body: CaseCreateInput,
    claims: dict = Depends(_forensic_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    now = datetime.now(timezone.utc)
    case_id = uuid.uuid4()
    case_number = f"SEN-{now:%Y%m%d}-{case_id.hex[:8].upper()}"
    with db.begin():
        row = ForensicCase(
            id=case_id,
            case_number=case_number,
            title=body.title,
            description=body.description,
            severity=body.severity,
            created_by_subject=actor,
        )
        db.add(row)
        db.flush()
        for employee_id in body.assigned_investigator_ids:
            _assign_employee(db, case_id=case_id, employee_id=employee_id, actor_subject=actor, now=now)
        append_audit_entry(
            db,
            actor_subject=actor,
            action="forensics.case.created",
            payload={"case_id": str(case_id), "case_number": case_number, "severity": body.severity,
                     "assigned_investigator_ids": [str(value) for value in body.assigned_investigator_ids]},
        )
        result = _case_view(db, row)
    return result


@router.get("/cases")
def list_cases(
    limit: int = Query(default=100, ge=1, le=500),
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    actor = _actor(claims)
    with db.begin():
        if _is_admin(claims):
            rows = db.execute(
                select(ForensicCase).order_by(ForensicCase.updated_at.desc()).limit(limit)
            ).scalars().all()
            scope = "all_cases"
        else:
            employee = _employee_for_claims(db, claims)
            rows = db.execute(
                select(ForensicCase)
                .join(ForensicCaseAssignment, ForensicCaseAssignment.case_id == ForensicCase.id)
                .where(ForensicCaseAssignment.employee_id == employee.id, ForensicCaseAssignment.revoked_at.is_(None))
                .order_by(ForensicCase.updated_at.desc())
                .limit(limit)
            ).scalars().all() if employee else []
            scope = "assigned_cases"
        result = [_case_view(db, row) for row in rows]
        append_audit_entry(
            db,
            actor_subject=actor,
            action="forensics.case.listed",
            payload={"scope": scope, "result_count": len(result)},
        )
    return result


@router.get("/cases/{case_id}")
def get_case(
    case_id: uuid.UUID,
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    denied = False
    result = None
    with db.begin():
        row = db.get(ForensicCase, case_id)
        if row is None or not _case_access(db, case_id, claims):
            denied = True
            append_audit_entry(
                db,
                actor_subject=actor,
                action="forensics.case.access_denied",
                payload={"case_id": str(case_id), "reason": "case_missing_or_unassigned"},
            )
        else:
            result = _case_view(db, row)
            append_audit_entry(
                db,
                actor_subject=actor,
                action="forensics.case.viewed",
                payload={"case_id": str(case_id)},
            )
    if denied or result is None:
        raise HTTPException(status_code=404, detail="Forensic case not found")
    return result


@router.patch("/cases/{case_id}/status")
def update_case_status(
    case_id: uuid.UUID,
    body: CaseStatusInput,
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    denied = False
    result = None
    with db.begin():
        row = db.execute(select(ForensicCase).where(ForensicCase.id == case_id).with_for_update()).scalar_one_or_none()
        if row is None or not _case_access(db, case_id, claims):
            denied = True
            append_audit_entry(db, actor_subject=actor, action="forensics.case.access_denied",
                               payload={"case_id": str(case_id), "reason": "case_missing_or_unassigned"})
        elif row.status == "closed" and body.status != "closed":
            raise HTTPException(status_code=409, detail="Closed forensic cases cannot be reopened")
        else:
            previous_status = row.status
            if previous_status != body.status:
                row.status = body.status
                row.updated_at = datetime.now(timezone.utc)
                row.closed_at = row.updated_at if body.status == "closed" else None
                append_audit_entry(db, actor_subject=actor, action="forensics.case.status_updated",
                                   payload={"case_id": str(case_id), "previous_status": previous_status,
                                            "status": body.status})
            result = _case_view(db, row)
    if denied or result is None:
        raise HTTPException(status_code=404, detail="Forensic case not found")
    return result


@router.post("/cases/{case_id}/assignments")
def assign_case(
    case_id: uuid.UUID,
    body: CaseAssignmentInput,
    claims: dict = Depends(_forensic_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    now = datetime.now(timezone.utc)
    with db.begin():
        case = db.execute(select(ForensicCase).where(ForensicCase.id == case_id).with_for_update()).scalar_one_or_none()
        if case is None:
            raise HTTPException(status_code=404, detail="Forensic case not found")
        assignment = _assign_employee(db, case_id=case_id, employee_id=body.employee_id, actor_subject=actor, now=now)
        db.flush()
        append_audit_entry(db, actor_subject=actor, action="forensics.case.investigator_assigned",
                           payload={"case_id": str(case_id), "employee_id": str(body.employee_id)})
        result = {"assignment_id": str(assignment.id), "case_id": str(case_id),
                  "employee_id": str(body.employee_id), "assigned_at": assignment.assigned_at.isoformat(),
                  "status": "active"}
    return result


@router.delete("/cases/{case_id}/assignments/{employee_id}")
def revoke_case_assignment(
    case_id: uuid.UUID,
    employee_id: uuid.UUID,
    claims: dict = Depends(_forensic_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    now = datetime.now(timezone.utc)
    with db.begin():
        row = db.execute(
            select(ForensicCaseAssignment)
            .join(ForensicCase, ForensicCase.id == ForensicCaseAssignment.case_id)
            .where(ForensicCase.id == case_id, ForensicCaseAssignment.employee_id == employee_id)
            .with_for_update()
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Case assignment not found")
        if row.revoked_at is None:
            row.revoked_at = now
            append_audit_entry(db, actor_subject=actor, action="forensics.case.investigator_unassigned",
                               payload={"case_id": str(case_id), "employee_id": str(employee_id)})
    return {"case_id": str(case_id), "employee_id": str(employee_id), "status": "revoked",
            "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None}


@router.post("/cases/{case_id}/evidence", status_code=status.HTTP_201_CREATED)
def collect_evidence(
    case_id: uuid.UUID,
    body: EvidenceCreateInput,
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    evidence_id = uuid.uuid4()
    collected_at = datetime.now(timezone.utc)
    denied = False
    result = None
    with db.begin():
        case = db.get(ForensicCase, case_id)
        if case is None or not _case_access(db, case_id, claims):
            denied = True
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.access_denied",
                               payload={"case_id": str(case_id), "reason": "case_missing_or_unassigned"})
        else:
            if case.status == "closed":
                raise HTTPException(status_code=409, detail="Evidence cannot be added to a closed case")
            source_event = None
            if body.evidence_type == "endpoint_event_snapshot":
                if body.source_event_id is None:
                    raise HTTPException(status_code=422, detail="source_event_id is required for event snapshots")
                source_event = db.get(EndpointEvent, body.source_event_id)
                if source_event is None:
                    raise HTTPException(status_code=404, detail="Endpoint event not found")
                if body.device_id and body.device_id != source_event.device_id:
                    raise HTTPException(status_code=422, detail="device_id does not match the source event")
                if body.employee_id and body.employee_id != source_event.employee_id:
                    raise HTTPException(status_code=422, detail="employee_id does not match the source event")
                device_id = source_event.device_id
                employee_id = source_event.employee_id
                source_reference = body.source_reference or f"endpoint-event:{source_event.id}"
                integrity_scope = "manifest_only"
                original_occurred_at = source_event.occurred_at
                event_data = _event_snapshot(source_event)
            else:
                if body.source_event_id is not None:
                    raise HTTPException(status_code=422, detail="source_event_id is only valid for endpoint event snapshots")
                if body.device_id is None:
                    raise HTTPException(status_code=422, detail="device_id is required for reference evidence")
                device = db.get(Device, body.device_id)
                if device is None:
                    raise HTTPException(status_code=404, detail="Source device not found")
                if body.employee_id is not None and db.get(Employee, body.employee_id) is None:
                    raise HTTPException(status_code=404, detail="Employee not found")
                device_id = device.id
                employee_id = body.employee_id
                source_reference = body.source_reference or f"device:{device.id}"
                integrity_scope = "reference_only"
                original_occurred_at = None
                event_data = None

            manifest = {
                "schema_version": 1,
                "evidence_id": str(evidence_id),
                "case_id": str(case_id),
                "evidence_type": body.evidence_type,
                "source_device_id": str(device_id),
                "employee_id": str(employee_id) if employee_id else None,
                "source_reference": source_reference,
                "original_file_sha256_claim": body.original_file_sha256.lower() if body.original_file_sha256 else None,
                "metadata": body.metadata,
                "collected_by_subject": actor,
                "collected_at": collected_at.isoformat(),
                "source_event": event_data,
            }
            manifest_digest = hash_manifest(manifest)
            evidence = ForensicEvidence(
                id=evidence_id,
                case_id=case_id,
                source_event_id=source_event.id if source_event else None,
                source_device_id=device_id,
                employee_id=employee_id,
                evidence_type=body.evidence_type,
                source_reference=source_reference,
                original_file_sha256=body.original_file_sha256.lower() if body.original_file_sha256 else None,
                manifest=manifest,
                manifest_sha256=manifest_digest,
                integrity_scope=integrity_scope,
                collected_by_subject=actor,
                original_occurred_at=original_occurred_at,
            )
            db.add(evidence)
            db.flush()
            _append_custody(
                db,
                evidence_id=evidence_id,
                actor_subject=actor,
                action="collected",
                payload={"manifest_sha256": manifest_digest, "integrity_scope": integrity_scope},
            )
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.collected",
                               payload={"case_id": str(case_id), "evidence_id": str(evidence_id),
                                        "source_event_id": str(source_event.id) if source_event else None,
                                        "manifest_sha256": manifest_digest})
            result = _evidence_view(evidence, include_manifest=True)
    if denied or result is None:
        raise HTTPException(status_code=404, detail="Forensic case not found")
    return result


@router.get("/cases/{case_id}/evidence")
def list_case_evidence(
    case_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    actor = _actor(claims)
    denied = False
    result: list[dict[str, Any]] = []
    with db.begin():
        if db.get(ForensicCase, case_id) is None or not _case_access(db, case_id, claims):
            denied = True
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.access_denied",
                               payload={"case_id": str(case_id), "reason": "case_missing_or_unassigned"})
        else:
            rows = db.execute(
                select(ForensicEvidence)
                .where(ForensicEvidence.case_id == case_id)
                .order_by(ForensicEvidence.collected_at.desc())
                .limit(limit)
            ).scalars().all()
            for row in rows:
                _append_custody(db, evidence_id=row.id, actor_subject=actor, action="listed", payload={"case_id": str(case_id)})
                result.append(_evidence_view(row))
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.listed",
                               payload={"case_id": str(case_id), "result_count": len(rows)})
    if denied:
        raise HTTPException(status_code=404, detail="Forensic case not found")
    return result


@router.get("/evidence/{evidence_id}")
def get_evidence(
    evidence_id: uuid.UUID,
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    denied = False
    result = None
    with db.begin():
        row = db.execute(select(ForensicEvidence).where(ForensicEvidence.id == evidence_id).with_for_update()).scalar_one_or_none()
        if row is None or not _case_access(db, row.case_id, claims):
            denied = True
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.access_denied",
                               payload={"evidence_id": str(evidence_id), "reason": "evidence_missing_or_case_unassigned"})
        else:
            result = {**_evidence_view(row, include_manifest=True), **_verify_result(db, row)}
            _append_custody(db, evidence_id=row.id, actor_subject=actor, action="viewed", payload={"case_id": str(row.case_id)})
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.viewed",
                               payload={"case_id": str(row.case_id), "evidence_id": str(row.id)})
    if denied or result is None:
        raise HTTPException(status_code=404, detail="Forensic evidence not found")
    return result


@router.get("/evidence/{evidence_id}/custody")
def get_custody_history(
    evidence_id: uuid.UUID,
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    denied = False
    result = None
    with db.begin():
        evidence = db.execute(select(ForensicEvidence).where(ForensicEvidence.id == evidence_id).with_for_update()).scalar_one_or_none()
        if evidence is None or not _case_access(db, evidence.case_id, claims):
            denied = True
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.access_denied",
                               payload={"evidence_id": str(evidence_id), "reason": "evidence_missing_or_case_unassigned"})
        else:
            before_access = _custody_rows(db, evidence_id)
            verified = _chain_verified(before_access)
            _append_custody(db, evidence_id=evidence_id, actor_subject=actor, action="custody_viewed",
                            payload={"chain_verified_before_access": verified})
            rows = _custody_rows(db, evidence_id)
            result = {"evidence_id": str(evidence_id), "custody_chain_verified_before_access": verified,
                      "entries": [_custody_view(row) for row in rows]}
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.custody_viewed",
                               payload={"case_id": str(evidence.case_id), "evidence_id": str(evidence_id)})
    if denied or result is None:
        raise HTTPException(status_code=404, detail="Forensic evidence not found")
    return result


@router.post("/evidence/{evidence_id}/verify")
def verify_evidence(
    evidence_id: uuid.UUID,
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor = _actor(claims)
    denied = False
    result = None
    with db.begin():
        evidence = db.execute(select(ForensicEvidence).where(ForensicEvidence.id == evidence_id).with_for_update()).scalar_one_or_none()
        if evidence is None or not _case_access(db, evidence.case_id, claims):
            denied = True
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.access_denied",
                               payload={"evidence_id": str(evidence_id), "reason": "evidence_missing_or_case_unassigned"})
        else:
            result = {"evidence_id": str(evidence_id), **_verify_result(db, evidence)}
            _append_custody(db, evidence_id=evidence_id, actor_subject=actor, action="integrity_checked",
                            payload={"integrity_status": result["integrity_status"],
                                     "manifest_hash_matches": result["manifest_hash_matches"],
                                     "custody_chain_verified": result["custody_chain_verified"]})
            append_audit_entry(db, actor_subject=actor, action="forensics.evidence.integrity_checked",
                               payload={"case_id": str(evidence.case_id), "evidence_id": str(evidence_id),
                                        "integrity_status": result["integrity_status"]})
    if denied or result is None:
        raise HTTPException(status_code=404, detail="Forensic evidence not found")
    return result


@router.get("/cases/{case_id}/export")
def export_case_manifest(
    case_id: uuid.UUID,
    limit: int = Query(default=500, ge=1, le=1000),
    claims: dict = Depends(_forensic_actor),
    db: Session = Depends(get_db),
) -> JSONResponse:
    actor = _actor(claims)
    export_id = uuid.uuid4()
    denied = False
    response_package = None
    response_hash = None
    with db.begin():
        case = db.get(ForensicCase, case_id)
        if case is None or not _case_access(db, case_id, claims):
            denied = True
            append_audit_entry(db, actor_subject=actor, action="forensics.export.access_denied",
                               payload={"case_id": str(case_id), "reason": "case_missing_or_unassigned"})
        else:
            case_data = _case_view(db, case)
            total_evidence_count = db.execute(
                select(func.count()).select_from(ForensicEvidence).where(ForensicEvidence.case_id == case_id)
            ).scalar_one()
            evidence_rows = db.execute(
                select(ForensicEvidence)
                .where(ForensicEvidence.case_id == case_id)
                .order_by(ForensicEvidence.collected_at.asc())
                .limit(limit)
            ).scalars().all()
            for evidence in evidence_rows:
                _append_custody(db, evidence_id=evidence.id, actor_subject=actor, action="exported",
                                payload={"export_id": str(export_id), "case_id": str(case_id)})
            evidence_bundle = []
            for evidence in evidence_rows:
                custody = _custody_rows(db, evidence.id)
                evidence_bundle.append({
                    **_evidence_view(evidence, include_manifest=True),
                    **_verify_result(db, evidence),
                    "custody": [_custody_view(entry) for entry in custody],
                })
            response_package = {
                "export_id": str(export_id),
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "export_type": "forensic_case_manifest",
                "artifact_bytes_included": False,
                "evidence_total_count": total_evidence_count,
                "evidence_included_count": len(evidence_bundle),
                "evidence_truncated": total_evidence_count > len(evidence_bundle),
                "case": case_data,
                "evidence": evidence_bundle,
            }
            response_hash = hash_manifest(response_package)
            append_audit_entry(db, actor_subject=actor, action="forensics.case.exported",
                               payload={"case_id": str(case_id), "export_id": str(export_id),
                                        "evidence_count": len(evidence_bundle), "evidence_total_count": total_evidence_count,
                                        "evidence_truncated": total_evidence_count > len(evidence_bundle),
                                        "manifest_sha256": response_hash})
    if denied or response_package is None or response_hash is None:
        raise HTTPException(status_code=404, detail="Forensic case not found")
    return JSONResponse(
        content={"manifest_sha256": response_hash, "package": response_package},
        headers={"X-Sentinel-Manifest-SHA256": response_hash},
    )
