"""Authenticated endpoint telemetry ingestion and investigator retrieval."""

from datetime import datetime
import hashlib
import json
from typing import Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from sentinel.db import get_db
from sentinel.models import Device, EndpointEvent
from sentinel.security import require_device_writer
from sentinel.session_access import require_active_session_role
from sentinel.services.audit import append_audit_entry

router = APIRouter(prefix="/endpoint-events", tags=["endpoint events"])


class EndpointEventInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_event_id: str = Field(min_length=1, max_length=160)
    event_type: str = Field(min_length=2, max_length=80, pattern=r"^[a-z][a-z0-9_.-]+$")
    occurred_at: datetime
    payload: dict[str, Any]

    @field_validator("occurred_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value

    @field_validator("payload")
    @classmethod
    def bound_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("payload must be valid JSON") from exc
        if len(encoded) > 64 * 1024:
            raise ValueError("payload exceeds 64 KiB")
        return value


@router.post("", status_code=status.HTTP_201_CREATED)
def ingest_event(
    body: EndpointEventInput,
    claims: dict = Depends(require_device_writer),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        device_id = uuid.UUID(claims.get("device_id", ""))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=403, detail="Token has no valid device identity") from exc

    try:
        with db.begin():
            device = db.get(Device, device_id)
            if device is None or device.status != "enrolled":
                raise HTTPException(status_code=403, detail="Device is not enrolled")

            inserted_id = db.execute(
                insert(EndpointEvent)
                .values(
                    source_event_id=body.source_event_id,
                    event_type=body.event_type,
                    employee_id=None,
                    device_id=device_id,
                    occurred_at=body.occurred_at,
                    payload=body.payload,
                )
                .on_conflict_do_nothing(constraint="uq_endpoint_source_event")
                .returning(EndpointEvent.id)
            ).scalar_one_or_none()
            if inserted_id is None:
                existing = db.execute(
                    select(EndpointEvent).where(
                        EndpointEvent.device_id == device_id,
                        EndpointEvent.source_event_id == body.source_event_id,
                    )
                ).scalar_one()
                same_event = (
                    existing.event_type == body.event_type
                    and existing.occurred_at == body.occurred_at
                    and existing.payload == body.payload
                )
                if not same_event:
                    raise HTTPException(status_code=409, detail="Source event ID already used for different data")
                return JSONResponse(status_code=200, content={"event_id": str(existing.id), "status": "already_received"})

            append_audit_entry(
                db,
                actor_subject=claims["sub"],
                action="endpoint.event.ingested",
                payload={
                    "event_id": str(inserted_id),
                    "device_id": str(device_id),
                    "event_type": body.event_type,
                    "payload_sha256": hashlib.sha256(
                        json.dumps(body.payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    ).hexdigest(),
                },
            )
    except Exception:
        db.rollback()
        raise
    return {"event_id": str(inserted_id), "status": "accepted"}


@router.get("")
def list_events(
    limit: int = Query(default=100, ge=1, le=500),
    claims: dict = Depends(require_active_session_role("security_admin")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(EndpointEvent).order_by(EndpointEvent.occurred_at.desc()).limit(limit)
    ).scalars().all()
    return [
        {
            "event_id": str(row.id),
            "event_type": row.event_type,
            "employee_id": str(row.employee_id) if row.employee_id else None,
            "device_id": str(row.device_id),
            "occurred_at": row.occurred_at.isoformat(),
            "received_at": row.received_at.isoformat() if row.received_at else None,
            "payload": row.payload,
        }
        for row in rows
    ]
