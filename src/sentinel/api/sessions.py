"""OIDC-backed employee session lifecycle and controlled administrator revocation."""

from datetime import datetime, timedelta, timezone
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from sentinel.db import get_db
from sentinel.config import settings
from sentinel.models import AuthenticationLog, DomainAccount, Employee, EmployeeSession
from sentinel.security import get_token_claims
from sentinel.services.audit import append_audit_entry
from sentinel.session_access import require_active_session_role

router = APIRouter(prefix="/sessions", tags=["employee sessions"])


class RevokeSessionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=240)

    @field_validator("reason")
    @classmethod
    def reason_must_contain_text(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 3:
            raise ValueError("reason must contain at least 3 non-whitespace characters")
        return value


def _identity(claims: dict[str, Any]) -> tuple[str, str]:
    issuer = claims.get("iss")
    subject = claims.get("sub")
    if not isinstance(issuer, str) or not isinstance(subject, str) or len(issuer) > 512 or len(subject) > 255:
        raise HTTPException(status_code=401, detail="Invalid identity claims")
    if claims.get("client_type") == "device":
        raise HTTPException(status_code=403, detail="Human identity required")
    return issuer, subject


def _amr_text(claims: dict[str, Any]) -> str:
    methods = claims.get("amr", [])
    if isinstance(methods, str):
        methods = [methods]
    if not isinstance(methods, list):
        return "oidc+mfa"
    values = sorted({method for method in methods if isinstance(method, str)})
    return ("oidc+" + ",".join(values))[:255] if values else "oidc+mfa"


def _session_view(row: EmployeeSession) -> dict[str, Any]:
    ended_at = row.logout_at
    duration = int((ended_at - row.login_at).total_seconds()) if ended_at and row.login_at else None
    return {
        "session_id": str(row.id),
        "employee_id": str(row.employee_id),
        "login_at": row.login_at.isoformat() if row.login_at else None,
        "expires_at": row.expires_at.isoformat(),
        "logout_at": ended_at.isoformat() if ended_at else None,
        "duration_seconds": duration,
        "authentication_method": row.authentication_method,
        "client_ip": row.client_ip,
        "status": row.status,
        "termination_reason": row.termination_reason,
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def start_session(
    request: Request,
    claims: dict = Depends(get_token_claims),
    db: Session = Depends(get_db),
    idempotency_key: uuid.UUID = Header(alias="Idempotency-Key"),
) -> dict[str, Any]:
    """Record a session only for a verified MFA identity pre-mapped to an active employee."""
    issuer, subject = _identity(claims)
    client_ip = request.client.host if request.client else None
    username_claim = claims.get("preferred_username") or claims.get("upn")
    username = username_claim[:255] if isinstance(username_claim, str) else None
    auth_method = _amr_text(claims)
    response: dict[str, Any] | None = None
    denied = False

    with db.begin():
        mapping = db.execute(
            select(DomainAccount, Employee)
            .join(Employee, Employee.id == DomainAccount.employee_id)
            .where(DomainAccount.issuer == issuer, DomainAccount.subject == subject)
        ).one_or_none()
        if mapping is None or not mapping[1].active:
            denied = True
            db.add(
                AuthenticationLog(
                    employee_id=mapping[0].employee_id if mapping else None,
                    idp_issuer=issuer,
                    idp_subject=subject,
                    username=username,
                    client_ip=client_ip,
                    authentication_method=auth_method,
                    outcome="denied",
                    reason="employee_not_provisioned" if mapping is None else "employee_disabled",
                )
            )
            append_audit_entry(
                db,
                actor_subject=subject,
                action="authentication.session_start.denied",
                payload={"reason": "employee_not_provisioned" if mapping is None else "employee_disabled"},
            )
        else:
            employee = mapping[1]
            previous = db.execute(
                select(EmployeeSession).where(
                    EmployeeSession.idp_issuer == issuer,
                    EmployeeSession.idp_subject == subject,
                    EmployeeSession.start_request_key == idempotency_key,
                )
            ).scalar_one_or_none()
            if previous is not None:
                if previous.status != "active" or previous.expires_at <= datetime.now(timezone.utc):
                    raise HTTPException(status_code=409, detail="This session start request was already terminated")
                response = {**_session_view(previous), "status": "already_active"}
            else:
                inserted_id = db.execute(
                    insert(EmployeeSession)
                    .values(
                        employee_id=employee.id,
                        idp_issuer=issuer,
                        idp_subject=subject,
                        start_request_key=idempotency_key,
                        authentication_method=auth_method,
                        client_ip=client_ip,
                        expires_at=datetime.now(timezone.utc) + timedelta(hours=settings.session_max_hours),
                        status="active",
                    )
                    .on_conflict_do_nothing(constraint="uq_session_start_request")
                    .returning(EmployeeSession.id)
                ).scalar_one_or_none()
                if inserted_id is None:
                    previous = db.execute(
                        select(EmployeeSession).where(
                            EmployeeSession.idp_issuer == issuer,
                            EmployeeSession.idp_subject == subject,
                            EmployeeSession.start_request_key == idempotency_key,
                        )
                    ).scalar_one()
                    if previous.status != "active" or previous.expires_at <= datetime.now(timezone.utc):
                        raise HTTPException(status_code=409, detail="This session start request was already terminated")
                    response = {**_session_view(previous), "status": "already_active"}
                else:
                    session_row = db.get(EmployeeSession, inserted_id)
                    db.add(
                        AuthenticationLog(
                            employee_id=employee.id,
                            idp_issuer=issuer,
                            idp_subject=subject,
                            username=username,
                            client_ip=client_ip,
                            authentication_method=auth_method,
                            outcome="success",
                        )
                    )
                    append_audit_entry(
                        db,
                        actor_subject=subject,
                        action="employee.session.started",
                        payload={"session_id": str(inserted_id), "employee_id": str(employee.id)},
                    )
                    response = {**_session_view(session_row), "status": "active"}

    if denied:
        raise HTTPException(status_code=403, detail="Employee identity is not provisioned")
    if response is None:
        raise HTTPException(status_code=500, detail="Session could not be established")
    return JSONResponse(status_code=200, content=response) if response["status"] == "already_active" else response


@router.post("/{session_id}/logout")
def logout_session(
    session_id: uuid.UUID,
    claims: dict = Depends(get_token_claims),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    issuer, subject = _identity(claims)
    now = datetime.now(timezone.utc)
    with db.begin():
        row = db.execute(
            select(EmployeeSession)
            .where(
                EmployeeSession.id == session_id,
                EmployeeSession.idp_issuer == issuer,
                EmployeeSession.idp_subject == subject,
            )
            .with_for_update()
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Session not found")
        if row.status == "active":
            row.status = "terminated"
            row.logout_at = now
            row.termination_reason = "employee_logout"
            append_audit_entry(
                db,
                actor_subject=subject,
                action="employee.session.ended",
                payload={"session_id": str(session_id), "reason": "employee_logout"},
            )
    return {"session_id": str(session_id), "status": "terminated"}


@router.get("/me")
def my_sessions(
    limit: int = 50,
    claims: dict = Depends(get_token_claims),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    issuer, subject = _identity(claims)
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=422, detail="limit must be from 1 to 100")
    account = db.execute(
        select(DomainAccount, Employee)
        .join(Employee, Employee.id == DomainAccount.employee_id)
        .where(
            DomainAccount.issuer == issuer,
            DomainAccount.subject == subject,
            Employee.active.is_(True),
        )
    ).one_or_none()
    if account is None:
        raise HTTPException(status_code=403, detail="Employee identity is not provisioned")
    rows = db.execute(
        select(EmployeeSession)
        .where(EmployeeSession.employee_id == account[0].employee_id)
        .order_by(EmployeeSession.login_at.desc())
        .limit(limit)
    ).scalars().all()
    return [_session_view(row) for row in rows]


@router.get("/active")
def active_sessions(
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(EmployeeSession)
        .where(
            EmployeeSession.status == "active",
            EmployeeSession.expires_at > datetime.now(timezone.utc),
        )
        .order_by(EmployeeSession.login_at.desc())
        .limit(500)
    ).scalars().all()
    return [_session_view(row) for row in rows]


@router.post("/{session_id}/revoke")
def revoke_session(
    session_id: uuid.UUID,
    body: RevokeSessionInput,
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    with db.begin():
        row = db.execute(
            select(EmployeeSession).where(EmployeeSession.id == session_id).with_for_update()
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Session not found")
        if row.status == "active":
            row.status = "terminated"
            row.logout_at = datetime.now(timezone.utc)
            row.termination_reason = "administrator_revocation"
            append_audit_entry(
                db,
                actor_subject=claims["sub"],
                action="administrator.session.revoked",
                payload={
                    "session_id": str(session_id),
                    "employee_id": str(row.employee_id),
                    "reason": body.reason.strip(),
                },
            )
    return {"session_id": str(session_id), "status": "terminated"}


@router.get("/active/{session_id}")
def active_session_detail(
    session_id: uuid.UUID,
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.execute(
        select(EmployeeSession).where(EmployeeSession.id == session_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return _session_view(row)
