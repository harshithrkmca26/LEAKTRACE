"""Allowlisted Windows Security event log reader and data-minimized event mapper."""

from dataclasses import dataclass
from datetime import datetime, timezone
import ntpath
from typing import Any, Iterable

import win32evtlog


CHANNEL = "Security"
EVENT_TYPES = {
    4624: "logon.success",
    4625: "logon.failure",
    4634: "logoff",
    1102: "audit.log_cleared",
    4663: "file.access",
    4688: "application.start",
}


@dataclass(frozen=True)
class EventBatch:
    events: tuple[Any, ...]
    newest_record: int
    oldest_record: int
    gap_detected: bool
    newest_record_time: datetime | None = None
    newest_event_id: int | None = None


class SecurityLogReader:
    """Reads only new records from the Security channel; does not enable audit policy."""

    def read_after(
        self,
        last_record: int | None,
        last_record_time: str | None = None,
        last_event_id: int | None = None,
    ) -> EventBatch:
        handle = win32evtlog.OpenEventLog(None, CHANNEL)
        try:
            count = win32evtlog.GetNumberOfEventLogRecords(handle)
            if count <= 0:
                gap = last_record is not None and last_record > 0
                return EventBatch((), 0 if gap else (last_record or 0), 0, gap)
            newest_records = win32evtlog.ReadEventLog(
                handle,
                win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ,
                0,
            )
            if not newest_records:
                return EventBatch((), last_record or 0, 0, False)

            newest = int(newest_records[0].RecordNumber)
            newest_record_time = _time_utc(newest_records[0].TimeGenerated)
            newest_event_id = int(newest_records[0].EventID) & 0xFFFF
            oldest = win32evtlog.GetOldestEventLogRecord(handle)
            if last_record is None:
                return EventBatch((), newest, oldest, False, newest_record_time, newest_event_id)
            if newest < last_record:
                return EventBatch((), newest, oldest, True, newest_record_time, newest_event_id)

            # Detect a cleared Security log even if the new log has already accumulated
            # past the old record number. Compare the old checkpoint record's timestamp
            # and event ID before trusting that numeric record ID again.
            gap = oldest > last_record + 1
            if not gap and last_record_time is not None and last_event_id is not None:
                checkpoint_events = win32evtlog.ReadEventLog(
                    handle,
                    win32evtlog.EVENTLOG_SEEK_READ | win32evtlog.EVENTLOG_FORWARDS_READ,
                    last_record,
                )
                if not checkpoint_events or int(checkpoint_events[0].RecordNumber) != last_record:
                    return EventBatch((), newest, oldest, True, newest_record_time, newest_event_id)
                checkpoint_event = checkpoint_events[0]
                expected_time = datetime.fromisoformat(last_record_time).astimezone(timezone.utc)
                actual_time = _time_utc(checkpoint_event.TimeGenerated)
                actual_event_id = int(checkpoint_event.EventID) & 0xFFFF
                if actual_time != expected_time or actual_event_id != last_event_id:
                    return EventBatch((), newest, oldest, True, newest_record_time, newest_event_id)

            first_record = max(last_record + 1, oldest)
            if first_record > newest:
                previous_time = datetime.fromisoformat(last_record_time) if last_record_time else None
                return EventBatch((), last_record, oldest, gap, previous_time, last_event_id)

            # Seek from the checkpoint and read forward so bounded batches never skip
            # older unseen records when a device has been offline for a long period.
            records = win32evtlog.ReadEventLog(
                handle,
                win32evtlog.EVENTLOG_SEEK_READ | win32evtlog.EVENTLOG_FORWARDS_READ,
                first_record,
            )
            batch: list[Any] = []
            while records:
                for record in records:
                    record_number = int(record.RecordNumber)
                    if record_number > newest:
                        break
                    batch.append(record)
                    if len(batch) >= 10000:
                        break
                if len(batch) >= 10000 or (batch and int(batch[-1].RecordNumber) >= newest):
                    break
                records = win32evtlog.ReadEventLog(
                    handle,
                    win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ,
                    0,
                )
            batch_checkpoint = int(batch[-1].RecordNumber) if batch else last_record
            batch_time = _time_utc(batch[-1].TimeGenerated) if batch else (
                datetime.fromisoformat(last_record_time) if last_record_time else None
            )
            batch_event_id = (int(batch[-1].EventID) & 0xFFFF) if batch else last_event_id
            return EventBatch(tuple(batch), batch_checkpoint, oldest, gap, batch_time, batch_event_id)
        finally:
            win32evtlog.CloseEventLog(handle)


def _time_utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc)
        # pywin32 event timestamps are local-naive; preserve the correct instant.
        return value.astimezone().astimezone(timezone.utc)
    return datetime.fromtimestamp(value.timestamp(), tz=timezone.utc)


def _at(values: tuple[str, ...], index: int, *, max_length: int = 1024) -> str | None:
    if index >= len(values):
        return None
    value = values[index]
    return value if value and len(value) <= max_length and value not in {"-", "%%1936"} else None


def _under_monitored_root(path: str | None, roots: Iterable[str]) -> bool:
    if not path or not ntpath.isabs(path):
        return False
    normalized_path = ntpath.normcase(ntpath.normpath(path))
    for root in roots:
        normalized_root = ntpath.normcase(ntpath.normpath(root)).rstrip("\\")
        if normalized_path == normalized_root or normalized_path.startswith(normalized_root + "\\"):
            return True
    return False


def map_event(event: Any, monitored_roots: Iterable[str]) -> dict[str, Any] | None:
    """Return a safe API record or None when an event is outside configured scope."""
    event_id = int(event.EventID) & 0xFFFF
    event_type = EVENT_TYPES.get(event_id)
    if event_type is None:
        return None
    strings = tuple(str(value) for value in (event.StringInserts or ()))
    payload: dict[str, Any] = {
        "channel": CHANNEL,
        "event_id": event_id,
        "record_number": int(event.RecordNumber),
    }

    if event_id == 4663:
        object_type = _at(strings, 5)
        object_path = _at(strings, 6, max_length=4096)
        if object_type is None or object_type.casefold() != "file" or not _under_monitored_root(object_path, monitored_roots):
            return None
        payload.update(
            {
                "user_sid": _at(strings, 0),
                "object_type": object_type,
                "object_path": object_path,
                "access_mask": _at(strings, 9),
                "process_id": _at(strings, 10),
                "process_path": _at(strings, 11, max_length=4096),
            }
        )
    elif event_id == 4688:
        # Do not collect command lines: they may contain credentials or personal data.
        payload.update(
            {
                "user_sid": _at(strings, 0),
                "process_id": _at(strings, 4),
                "process_path": _at(strings, 5, max_length=4096),
                "parent_process_id": _at(strings, 7),
            }
        )
    elif event_id in (4624, 4625):
        payload.update(
            {
                "user_sid": _at(strings, 4),
                "logon_type": _at(strings, 10 if event_id == 4625 else 8),
                "failure_status": _at(strings, 7) if event_id == 4625 else None,
                "failure_sub_status": _at(strings, 9) if event_id == 4625 else None,
            }
        )
    elif event_id == 4634:  # logoff
        payload.update({"user_sid": _at(strings, 4), "logon_type": _at(strings, 8)})
    # Event 1102 has no user/file payload forwarded; the event ID itself records a log clear.

    occurred_at = _time_utc(event.TimeGenerated)
    source_id = f"security-{int(event.RecordNumber)}-{event_id}-{occurred_at.strftime('%Y%m%dT%H%M%S%fZ')}"
    return {
        "source_event_id": source_id,
        "event_type": event_type,
        "occurred_at": occurred_at.isoformat(),
        "payload": payload,
    }
