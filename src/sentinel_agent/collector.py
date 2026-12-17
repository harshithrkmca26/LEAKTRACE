"""Visible polling loop for allowlisted Windows Security audit events."""

from datetime import datetime, timezone
import logging
import threading

from sentinel_agent.config import AgentConfig
from sentinel_agent.eventlog import EventBatch, SecurityLogReader, map_event
from sentinel_agent.state import CheckpointStore
from sentinel_agent.transport import AgentTransport

LOG = logging.getLogger("sentinel-agent")


class AgentRunner:
    def __init__(
        self,
        config: AgentConfig,
        reader: SecurityLogReader | None = None,
        transport: AgentTransport | None = None,
    ) -> None:
        self.config = config
        self.reader = reader or SecurityLogReader()
        self.transport = transport or AgentTransport(config)
        self.checkpoints = CheckpointStore(config.checkpoint_path, config.device_id)
        self.checkpoint = self.checkpoints.load()
        self._last_health = datetime.min.replace(tzinfo=timezone.utc)

    def _health_event(self, *, state: str, batch: EventBatch | None = None) -> dict:
        now = datetime.now(timezone.utc)
        record = self.checkpoint.last_record_number or 0
        return {
            "source_event_id": (
                f"agent-health-{self.config.device_id}-{state}-{record}-{now.strftime('%Y%m%dT%H%M')}"
            ),
            "event_type": "agent.health",
            "occurred_at": now.isoformat(),
            "payload": {
                "channel": "Security",
                "reported_state": state,
                "last_record_number": self.checkpoint.last_record_number,
                "gap_detected": bool(batch and batch.gap_detected),
            },
        }

    def poll_once(self) -> None:
        batch = self.reader.read_after(
            self.checkpoint.last_record_number,
            self.checkpoint.last_record_time,
            self.checkpoint.last_event_id,
        )
        if self.checkpoint.last_record_number is None:
            # Do not upload pre-enrollment history. Establish a baseline and report the fact.
            self.checkpoint.last_record_number = batch.newest_record
            self.checkpoint.last_record_time = batch.newest_record_time.isoformat() if batch.newest_record_time else None
            self.checkpoint.last_event_id = batch.newest_event_id
            self.checkpoints.save(self.checkpoint)
            self.transport.send_event(self._health_event(state="baseline_started", batch=batch))
            self._last_health = datetime.now(timezone.utc)
            LOG.info("Monitoring baseline set at Security record %s", batch.newest_record)
            return

        if batch.gap_detected and batch.newest_record < self.checkpoint.last_record_number:
            LOG.error("Security event log reset detected; recording a monitoring gap")
            self.transport.send_event(self._health_event(state="log_reset", batch=batch))
            self.checkpoint.last_record_number = batch.newest_record
            self.checkpoint.last_record_time = batch.newest_record_time.isoformat() if batch.newest_record_time else None
            self.checkpoint.last_event_id = batch.newest_event_id
            self.checkpoints.save(self.checkpoint)
            self._last_health = datetime.now(timezone.utc)
            return

        # Only advance the durable checkpoint after every selected event was accepted.
        for event in batch.events:
            mapped = map_event(event, self.config.monitored_roots)
            if mapped is not None:
                self.transport.send_event(mapped)
        now = datetime.now(timezone.utc)
        if batch.gap_detected:
            LOG.error("Security event log rollover caused a collection gap")
            # Keep the checkpoint behind until the gap itself is recorded centrally.
            self.transport.send_event(self._health_event(state="monitoring_gap", batch=batch))
        self.checkpoint.last_record_number = batch.newest_record
        self.checkpoint.last_record_time = batch.newest_record_time.isoformat() if batch.newest_record_time else self.checkpoint.last_record_time
        self.checkpoint.last_event_id = batch.newest_event_id if batch.newest_event_id is not None else self.checkpoint.last_event_id
        self.checkpoints.save(self.checkpoint)

        if batch.gap_detected:
            self._last_health = now
        elif (now - self._last_health).total_seconds() >= self.config.health_seconds:
            self.transport.send_event(self._health_event(state="poll_ok", batch=batch))
            self._last_health = now
        LOG.info("Security log poll completed; checkpoint=%s", batch.newest_record)

    def run(self, stop_event: threading.Event) -> None:
        LOG.info("Visible SENTINEL agent started for device %s", self.config.device_id)
        while not stop_event.is_set():
            try:
                self.poll_once()
            except Exception:
                # Keep the service visible and retry later. No checkpoint is advanced on delivery failure.
                LOG.exception("Collection or delivery failed; monitoring may have a gap")
            stop_event.wait(self.config.poll_seconds)
        LOG.info("SENTINEL agent stopped")
