from datetime import datetime, timezone
import unittest

from sentinel.audit_chain import ZERO_HASH
from sentinel.forensics import hash_custody_entry, hash_manifest, verify_custody_chain


class ForensicIntegrityTests(unittest.TestCase):
    def test_manifest_hash_is_canonical(self) -> None:
        self.assertEqual(hash_manifest({"b": 2, "a": 1}), hash_manifest({"a": 1, "b": 2}))

    def test_custody_chain_verifies_and_detects_tampering(self) -> None:
        timestamp = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
        payload1 = {"sequence": 1, "evidence_id": "e-1", "manifest_sha256": "a" * 64}
        first_hash = hash_custody_entry(ZERO_HASH, timestamp, "investigator-1", "collected", payload1)
        payload2 = {"sequence": 2, "evidence_id": "e-1", "case_id": "c-1"}
        second_hash = hash_custody_entry(first_hash, timestamp, "investigator-2", "viewed", payload2)
        entries = [
            {
                "sequence": 1,
                "previous_hash": ZERO_HASH,
                "entry_hash": first_hash,
                "occurred_at": timestamp,
                "actor_subject": "investigator-1",
                "action": "collected",
                "payload": payload1,
            },
            {
                "sequence": 2,
                "previous_hash": first_hash,
                "entry_hash": second_hash,
                "occurred_at": timestamp,
                "actor_subject": "investigator-2",
                "action": "viewed",
                "payload": payload2,
            },
        ]
        self.assertTrue(verify_custody_chain(entries))
        entries[0]["payload"]["manifest_sha256"] = "b" * 64
        self.assertFalse(verify_custody_chain(entries))

    def test_empty_or_discontinuous_chain_is_invalid(self) -> None:
        self.assertFalse(verify_custody_chain([]))
        timestamp = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
        payload = {"sequence": 2, "evidence_id": "e-1"}
        entry_hash = hash_custody_entry(ZERO_HASH, timestamp, "investigator-1", "collected", payload)
        self.assertFalse(
            verify_custody_chain(
                [{
                    "sequence": 2,
                    "previous_hash": ZERO_HASH,
                    "entry_hash": entry_hash,
                    "occurred_at": timestamp,
                    "actor_subject": "investigator-1",
                    "action": "collected",
                    "payload": payload,
                }]
            )
        )


if __name__ == "__main__":
    unittest.main()
