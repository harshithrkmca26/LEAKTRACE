from datetime import datetime, timezone
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
import uuid
from unittest.mock import patch

import win32evtlog

from sentinel_agent.eventlog import SecurityLogReader, map_event
from sentinel_agent.state import Checkpoint, CheckpointStore
from sentinel_agent.collector import AgentRunner
from sentinel_agent.config import AgentConfig
from sentinel_agent.eventlog import EventBatch


class WindowsEventMappingTests(unittest.TestCase):
    def test_file_events_are_limited_to_configured_roots(self) -> None:
        inserts = (
            "S-1-5-21-1", "alice", "EXAMPLE", "0x123", "Security", "File", r"C:\Corp\plans\x.docx",
            "0x10", "ReadData", "0x1", "0x44", r"C:\Windows\explorer.exe",
        )
        event = SimpleNamespace(EventID=4663, RecordNumber=7, StringInserts=inserts,
                                TimeGenerated=datetime(2026, 12, 17, 10, tzinfo=timezone.utc))
        allowed = map_event(event, (r"C:\Corp",))
        outside = map_event(event, (r"C:\Company",))
        self.assertIsNotNone(allowed)
        self.assertIsNone(outside)
        self.assertEqual(allowed["event_type"], "file.access")
        self.assertEqual(allowed["payload"]["user_sid"], "S-1-5-21-1")

    def test_process_command_line_is_never_collected(self) -> None:
        inserts = (
            "S-1-5-21-1", "alice", "EXAMPLE", "0x123", "0x900", r"C:\Apps\tool.exe",
            "%%1938", "0x100", "--token=private-value",
        )
        event = SimpleNamespace(EventID=4688, RecordNumber=9, StringInserts=inserts,
                                TimeGenerated=datetime(2026, 12, 17, 10, tzinfo=timezone.utc))
        mapped = map_event(event, ())
        self.assertEqual(mapped["event_type"], "application.start")
        self.assertNotIn("command_line", mapped["payload"])
        self.assertNotIn("private-value", str(mapped))

    def test_unknown_event_id_is_ignored(self) -> None:
        event = SimpleNamespace(EventID=9999, RecordNumber=1, StringInserts=(),
                                TimeGenerated=datetime(2026, 12, 17, 10, tzinfo=timezone.utc))
        self.assertIsNone(map_event(event, ()))

    def test_security_log_clear_event_does_not_treat_fields_as_logoff_data(self) -> None:
        event = SimpleNamespace(
            EventID=1102,
            RecordNumber=12,
            StringInserts=("S-1-5-18", "HOST$", "EXAMPLE", "0x3e7"),
            TimeGenerated=datetime(2026, 12, 17, 10, tzinfo=timezone.utc),
        )
        mapped = map_event(event, ())
        self.assertEqual(mapped["event_type"], "audit.log_cleared")
        self.assertNotIn("logon_type", mapped["payload"])
        self.assertEqual(set(mapped["payload"]), {"channel", "event_id", "record_number"})

    def test_failed_logon_fields_follow_windows_event_schema(self) -> None:
        inserts = (
            "S-1-5-18", "HOST$", "EXAMPLE", "0x3e7", "S-1-0-0", "bad-user", "EXAMPLE",
            "0xc0000234", "%%2307", "0x0", "2",
        )
        event = SimpleNamespace(EventID=4625, RecordNumber=11, StringInserts=inserts,
                                TimeGenerated=datetime(2026, 12, 17, 10, tzinfo=timezone.utc))
        mapped = map_event(event, ())
        self.assertEqual(mapped["payload"]["logon_type"], "2")
        self.assertEqual(mapped["payload"]["failure_status"], "0xc0000234")
        self.assertEqual(mapped["payload"]["user_sid"], "S-1-0-0")


class CheckpointTests(unittest.TestCase):
    def test_checkpoint_round_trip_and_device_binding(self) -> None:
        device = uuid.uuid4()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            store = CheckpointStore(path, device)
            self.assertIsNone(store.load().last_record_number)
            store.save(Checkpoint(device, 123, "2026-12-17T10:00:00+00:00", 4624))
            self.assertEqual(store.load().last_record_number, 123)
            with self.assertRaises(RuntimeError):
                CheckpointStore(path, uuid.uuid4()).load()

    def test_checkpoint_rejects_incomplete_log_identity(self) -> None:
        device = uuid.uuid4()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            path.write_text('{"device_id":"' + str(device) + '","last_record_number":12}', encoding="utf-8")
            with self.assertRaises(RuntimeError):
                CheckpointStore(path, device).load()


class SecurityLogReaderTests(unittest.TestCase):
    def test_reads_forward_from_checkpoint_and_reports_rollover_gap(self) -> None:
        time_value = datetime(2026, 12, 17, 10, tzinfo=timezone.utc)
        records = [SimpleNamespace(RecordNumber=value, TimeGenerated=time_value, EventID=4663) for value in (50, 51, 52)]
        with (
            patch("sentinel_agent.eventlog.win32evtlog.OpenEventLog", return_value="handle"),
            patch("sentinel_agent.eventlog.win32evtlog.CloseEventLog"),
            patch("sentinel_agent.eventlog.win32evtlog.GetNumberOfEventLogRecords", return_value=100),
            patch("sentinel_agent.eventlog.win32evtlog.GetOldestEventLogRecord", return_value=50),
            patch(
                "sentinel_agent.eventlog.win32evtlog.ReadEventLog",
                side_effect=[[SimpleNamespace(RecordNumber=52, TimeGenerated=time_value, EventID=4663)], records],
            ) as read_log,
        ):
            batch = SecurityLogReader().read_after(10)
        self.assertEqual([row.RecordNumber for row in batch.events], [50, 51, 52])
        self.assertEqual(batch.newest_record, 52)
        self.assertTrue(batch.gap_detected)
        self.assertEqual(read_log.call_args_list[1].args[1], win32evtlog.EVENTLOG_SEEK_READ | win32evtlog.EVENTLOG_FORWARDS_READ)

    def test_baseline_does_not_return_preexisting_events(self) -> None:
        with (
            patch("sentinel_agent.eventlog.win32evtlog.OpenEventLog", return_value="handle"),
            patch("sentinel_agent.eventlog.win32evtlog.CloseEventLog"),
            patch("sentinel_agent.eventlog.win32evtlog.GetNumberOfEventLogRecords", return_value=3),
            patch("sentinel_agent.eventlog.win32evtlog.GetOldestEventLogRecord", return_value=40),
            patch("sentinel_agent.eventlog.win32evtlog.ReadEventLog", return_value=[SimpleNamespace(
                RecordNumber=42, TimeGenerated=datetime(2026, 12, 17, 10, tzinfo=timezone.utc), EventID=4624
            )]),
        ):
            batch = SecurityLogReader().read_after(None)
        self.assertEqual(batch.events, ())
        self.assertEqual(batch.newest_record, 42)
        self.assertFalse(batch.gap_detected)

    def test_record_number_reuse_after_log_clear_is_reported_as_gap(self) -> None:
        old_time = datetime(2026, 12, 16, 10, tzinfo=timezone.utc).isoformat()
        new_time = datetime(2026, 12, 17, 10, tzinfo=timezone.utc)
        newest_record = SimpleNamespace(RecordNumber=100, TimeGenerated=new_time, EventID=4624)
        reused_checkpoint = SimpleNamespace(RecordNumber=50, TimeGenerated=new_time, EventID=4624)
        with (
            patch("sentinel_agent.eventlog.win32evtlog.OpenEventLog", return_value="handle"),
            patch("sentinel_agent.eventlog.win32evtlog.CloseEventLog"),
            patch("sentinel_agent.eventlog.win32evtlog.GetNumberOfEventLogRecords", return_value=100),
            patch("sentinel_agent.eventlog.win32evtlog.GetOldestEventLogRecord", return_value=1),
            patch(
                "sentinel_agent.eventlog.win32evtlog.ReadEventLog",
                side_effect=[[newest_record], [reused_checkpoint]],
            ),
        ):
            batch = SecurityLogReader().read_after(50, old_time, 4688)
        self.assertTrue(batch.gap_detected)
        self.assertEqual(batch.newest_record, 100)
        self.assertEqual(batch.events, ())


class CollectorCheckpointTests(unittest.TestCase):
    def _config(self, path: Path) -> AgentConfig:
        device_id = uuid.uuid4()
        return AgentConfig(
            api_endpoint="https://api.example.test/api/v1/endpoint-events",
            token_endpoint="https://id.example.test/token",
            client_id="device-agent",
            device_id=device_id,
            certificate_path=path / "client.pem",
            private_key_path=path / "private.pem",
            checkpoint_path=path / "state.json",
            log_path=path / "agent.log",
            monitored_roots=(r"C:\Corp",),
            health_seconds=3600,
        )

    def test_checkpoint_advances_only_after_event_delivery(self) -> None:
        file_event = SimpleNamespace(
            EventID=4663,
            RecordNumber=21,
            StringInserts=("SID", "", "", "", "", "File", r"C:\Corp\a.txt", "", "", "0x2", "1", "app.exe"),
            TimeGenerated=datetime(2026, 12, 17, 10, tzinfo=timezone.utc),
        )

        class Reader:
            def __init__(self):
                self.batches = [
                    EventBatch((), 20, 1, False, datetime(2026, 12, 17, 10, tzinfo=timezone.utc), 4624),
                    EventBatch((file_event,), 21, 1, False, datetime(2026, 12, 17, 10, 1, tzinfo=timezone.utc), 4663),
                ]

            def read_after(self, last, last_time=None, last_event_id=None):
                return self.batches.pop(0)

        class Transport:
            def __init__(self):
                self.events = []
                self.fail_next = False

            def send_event(self, event):
                if self.fail_next:
                    self.fail_next = False
                    raise RuntimeError("offline")
                self.events.append(event)

        with tempfile.TemporaryDirectory() as directory:
            config = self._config(Path(directory))
            transport = Transport()
            runner = AgentRunner(config, reader=Reader(), transport=transport)
            runner.poll_once()
            self.assertEqual(runner.checkpoint.last_record_number, 20)
            transport.fail_next = True
            with self.assertRaises(RuntimeError):
                runner.poll_once()
            self.assertEqual(runner.checkpoint.last_record_number, 20)

    def test_agent_configuration_rejects_whole_drive_monitoring(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "client.pem").write_text("certificate", encoding="utf-8")
            (path / "private.pem").write_text("private key", encoding="utf-8")
            config = replace(self._config(path), monitored_roots=("C:\\",))
            with self.assertRaisesRegex(ValueError, "whole drive"):
                config.validate()


if __name__ == "__main__":
    unittest.main()
