"""Canonical forensic manifests and per-evidence custody hash chains."""

import hashlib
from datetime import datetime
from typing import Any, Iterable

from sentinel.audit_chain import ZERO_HASH, canonical_json, hash_entry


def hash_manifest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(manifest)).hexdigest()


def hash_custody_entry(
    previous_hash: str,
    occurred_at: datetime,
    actor_subject: str,
    action: str,
    payload: dict[str, Any],
) -> str:
    if not action or len(action) > 80:
        raise ValueError("custody action must be 1–80 characters")
    return hash_entry(previous_hash, occurred_at, actor_subject, f"forensic.custody.{action}", payload)


def verify_custody_chain(
    entries: Iterable[dict[str, Any]],
    initial_hash: str = ZERO_HASH,
) -> bool:
    entry_list = list(entries)
    if not entry_list:
        return False
    expected_previous = initial_hash
    expected_sequence = 1
    for entry in entry_list:
        try:
            if entry["sequence"] != expected_sequence or entry["previous_hash"] != expected_previous:
                return False
            expected = hash_custody_entry(
                expected_previous,
                entry["occurred_at"],
                entry["actor_subject"],
                entry["action"],
                entry["payload"],
            )
        except (KeyError, TypeError, ValueError):
            return False
        if entry["entry_hash"] != expected:
            return False
        expected_previous = expected
        expected_sequence += 1
    return True
