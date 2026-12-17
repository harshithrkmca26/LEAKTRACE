"""Atomic local checkpoint persistence for Windows Event Log record numbers."""

from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import tempfile
import uuid


@dataclass
class Checkpoint:
    device_id: uuid.UUID
    last_record_number: int | None
    last_record_time: str | None = None
    last_event_id: int | None = None


class CheckpointStore:
    def __init__(self, path: Path, device_id: uuid.UUID) -> None:
        self.path = path
        self.device_id = device_id

    def load(self) -> Checkpoint:
        if not self.path.exists():
            return Checkpoint(self.device_id, None)
        try:
            state = json.loads(self.path.read_text(encoding="utf-8"))
            if uuid.UUID(state["device_id"]) != self.device_id:
                raise ValueError("checkpoint belongs to another device")
            last = state.get("last_record_number")
            if last is not None and (not isinstance(last, int) or isinstance(last, bool) or last < 0):
                raise ValueError("invalid event record number")
            last_time = state.get("last_record_time")
            last_event_id = state.get("last_event_id")
            if last_time is not None:
                parsed_time = datetime.fromisoformat(last_time) if isinstance(last_time, str) else None
                if parsed_time is None or parsed_time.utcoffset() is None:
                    raise ValueError("invalid event record timestamp")
            if last_event_id is not None and (
                not isinstance(last_event_id, int) or isinstance(last_event_id, bool) or not 0 <= last_event_id <= 0xFFFF
            ):
                raise ValueError("invalid event ID")
            if last is None and (last_time is not None or last_event_id is not None):
                raise ValueError("event metadata exists without a checkpoint record")
            if last is not None and last > 0 and (last_time is None or last_event_id is None):
                raise ValueError("checkpoint record is missing log identity metadata")
            return Checkpoint(
                self.device_id,
                last,
                last_time,
                last_event_id,
            )
        except Exception as exc:
            raise RuntimeError(f"Cannot trust agent checkpoint at {self.path}") from exc

    def save(self, checkpoint: Checkpoint) -> None:
        if checkpoint.device_id != self.device_id:
            raise ValueError("Checkpoint device identity does not match configured device")
        if checkpoint.last_record_number is not None and checkpoint.last_record_number < 0:
            raise ValueError("Event record number cannot be negative")
        if checkpoint.last_record_number is not None and checkpoint.last_record_number > 0:
            if checkpoint.last_record_time is None or checkpoint.last_event_id is None:
                raise ValueError("Checkpoint record requires timestamp and event ID metadata")
            if datetime.fromisoformat(checkpoint.last_record_time).utcoffset() is None:
                raise ValueError("Checkpoint timestamp must include a timezone")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        content = json.dumps(
            {
                "device_id": str(checkpoint.device_id),
                "last_record_number": checkpoint.last_record_number,
                "last_record_time": checkpoint.last_record_time,
                "last_event_id": checkpoint.last_event_id,
            },
            separators=(",", ":"),
        )
        temporary_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.path.parent, delete=False, prefix=".sentinel-state-"
            ) as stream:
                temporary_path = stream.name
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_path, self.path)
        finally:
            if temporary_path and os.path.exists(temporary_path):
                os.unlink(temporary_path)
