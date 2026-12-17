from datetime import datetime, timedelta, timezone
import unittest

from sentinel.audit_chain import ZERO_HASH, hash_entry, verify_chain


class AuditChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.timestamp = datetime(2026, 12, 17, 10, 30, tzinfo=timezone.utc)

    def test_chain_verifies_and_detects_payload_change(self) -> None:
        first_payload = {"device_id": "d-1", "kind": "file.open"}
        first_hash = hash_entry(ZERO_HASH, self.timestamp, "agent-1", "event.ingested", first_payload)
        second_payload = {"alert_id": "a-2"}
        second_hash = hash_entry(first_hash, self.timestamp, "analyst-4", "alert.created", second_payload)
        entries = [
            {
                "previous_hash": ZERO_HASH,
                "entry_hash": first_hash,
                "occurred_at": self.timestamp,
                "actor_subject": "agent-1",
                "action": "event.ingested",
                "payload": first_payload,
            },
            {
                "previous_hash": first_hash,
                "entry_hash": second_hash,
                "occurred_at": self.timestamp,
                "actor_subject": "analyst-4",
                "action": "alert.created",
                "payload": second_payload,
            },
        ]
        self.assertTrue(verify_chain(entries))
        entries[0]["payload"]["kind"] = "file.deleted"
        self.assertFalse(verify_chain(entries))

    def test_hash_is_deterministic_for_mapping_order(self) -> None:
        left = hash_entry(ZERO_HASH, self.timestamp, None, "audit.test", {"b": 2, "a": 1})
        right = hash_entry(ZERO_HASH, self.timestamp, None, "audit.test", {"a": 1, "b": 2})
        self.assertEqual(left, right)

    def test_naive_timestamps_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            hash_entry(ZERO_HASH, datetime(2026, 12, 17, 10, 30), None, "audit.test", {})

    def test_equivalent_timezone_offsets_produce_the_same_hash(self) -> None:
        utc_timestamp = datetime(2026, 12, 17, 10, 30, tzinfo=timezone.utc)
        offset_timestamp = datetime(2026, 12, 17, 16, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
        self.assertEqual(
            hash_entry(ZERO_HASH, utc_timestamp, "actor", "audit.test", {}),
            hash_entry(ZERO_HASH, offset_timestamp, "actor", "audit.test", {}),
        )


if __name__ == "__main__":
    unittest.main()
