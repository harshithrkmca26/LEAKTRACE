"""Transactional persistence for the append-only audit hash chain."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from sentinel.audit_chain import hash_entry
from sentinel.models import AuditChainEntry, AuditChainHead


def append_audit_entry(
    session: Session,
    *,
    actor_subject: str | None,
    action: str,
    payload: dict[str, Any],
    occurred_at: datetime | None = None,
) -> AuditChainEntry:
    """Append under a PostgreSQL transaction lock. Caller owns the transaction."""
    # Serialize writers for the singleton chain head. Transaction-scoped lock is released on commit/rollback.
    session.execute(text("SELECT pg_advisory_xact_lock(1397048148)"))
    head = session.execute(
        select(AuditChainHead).where(AuditChainHead.id == 1).with_for_update()
    ).scalar_one()
    timestamp = occurred_at or datetime.now(timezone.utc)
    sequence = head.sequence + 1
    entry_hash = hash_entry(head.head_hash, timestamp, actor_subject, action, payload)
    entry = AuditChainEntry(
        sequence=sequence,
        previous_hash=head.head_hash,
        entry_hash=entry_hash,
        occurred_at=timestamp,
        actor_subject=actor_subject,
        action=action,
        payload=payload,
    )
    head.sequence = sequence
    head.head_hash = entry_hash
    session.add(entry)
    session.flush()
    return entry
