"""Pure functions for a tamper-evident, ordered SHA-256 audit chain."""

from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Iterable

ZERO_HASH = "0" * 64


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def hash_entry(
    previous_hash: str,
    occurred_at: datetime,
    actor_subject: str | None,
    action: str,
    payload: dict[str, Any],
) -> str:
    try:
        prefix = bytes.fromhex(previous_hash)
    except ValueError as exc:
        raise ValueError("previous_hash must be a 32-byte hexadecimal SHA-256 digest") from exc
    if len(prefix) != 32:
        raise ValueError("previous_hash must be a 32-byte hexadecimal SHA-256 digest")
    if occurred_at.tzinfo is None or occurred_at.utcoffset() is None:
        raise ValueError("occurred_at must include a timezone")
    body = {
        "occurred_at": occurred_at.astimezone(timezone.utc).isoformat(),
        "actor_subject": actor_subject,
        "action": action,
        "payload": payload,
    }
    return hashlib.sha256(prefix + b"\n" + canonical_json(body)).hexdigest()


def verify_chain(entries: Iterable[dict[str, Any]], initial_hash: str = ZERO_HASH) -> bool:
    """Verify entries in sequence order; each item includes `previous_hash` and `entry_hash`."""
    expected_previous = initial_hash
    for entry in entries:
        if entry["previous_hash"] != expected_previous:
            return False
        expected = hash_entry(
            expected_previous,
            entry["occurred_at"],
            entry.get("actor_subject"),
            entry["action"],
            entry["payload"],
        )
        if entry["entry_hash"] != expected:
            return False
        expected_previous = expected
    return True
