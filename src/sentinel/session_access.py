"""Authorization helpers that bind human API calls to an active SENTINEL session."""

import uuid
from datetime import datetime, timezone
from collections.abc import Callable
from typing import Any

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.db import get_db
from sentinel.models import Employee, EmployeeSession
from sentinel.security import check_roles, get_token_claims
from sentinel.services.audit import append_audit_entry


def require_active_session_role(
    *allowed_roles: str,
    audit_denied_action: str | None = None,
) -> Callable[..., dict[str, Any]]:
    def dependency(
        request: Request,
        claims: dict[str, Any] = Depends(get_token_claims),
        session_header: str | None = Header(default=None, alias="X-Sentinel-Session"),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        try:
            session_id = uuid.UUID(session_header or "")
        except (ValueError, TypeError, AttributeError) as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Active SENTINEL session required") from exc

        active_session = db.execute(
            select(EmployeeSession)
            .join(Employee, Employee.id == EmployeeSession.employee_id)
            .where(
                EmployeeSession.id == session_id,
                EmployeeSession.idp_issuer == claims.get("iss"),
                EmployeeSession.idp_subject == claims.get("sub"),
                Employee.active.is_(True),
            )
        ).scalar_one_or_none()
        if active_session is None or active_session.status != "active":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Active SENTINEL session required")
        if active_session.expires_at <= datetime.now(timezone.utc):
            now = datetime.now(timezone.utc)
            active_session.status = "terminated"
            active_session.logout_at = now
            active_session.termination_reason = "session_expired"
            append_audit_entry(
                db,
                actor_subject="sentinel-session-service",
                action="employee.session.expired",
                payload={"session_id": str(session_id), "employee_id": str(active_session.employee_id)},
                occurred_at=now,
            )
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="SENTINEL session expired")
        try:
            check_roles(claims, allowed_roles)
        except HTTPException:
            subject = claims.get("sub")
            db.rollback()
            if audit_denied_action and isinstance(subject, str) and 0 < len(subject) <= 255:
                with db.begin():
                    append_audit_entry(
                        db,
                        actor_subject=subject,
                        action=audit_denied_action,
                        payload={"method": request.method, "path": request.url.path, "reason": "insufficient_role"},
                    )
            raise
        # End the read transaction so a protected mutation route can start its own transaction.
        db.rollback()
        return claims

    return dependency
