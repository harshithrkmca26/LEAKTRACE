"""Validated configuration for the visible Windows event collector."""

from dataclasses import dataclass
import os
import ntpath
from pathlib import Path
from urllib.parse import urlparse
import uuid


@dataclass(frozen=True)
class AgentConfig:
    api_endpoint: str
    token_endpoint: str
    client_id: str
    device_id: uuid.UUID
    certificate_path: Path
    private_key_path: Path
    checkpoint_path: Path
    log_path: Path
    scope: str = "endpoint:write"
    poll_seconds: int = 5
    health_seconds: int = 60
    monitored_roots: tuple[str, ...] = ()

    @classmethod
    def from_env(cls) -> "AgentConfig":
        program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SENTINEL"
        root_values = os.getenv("SENTINEL_AGENT_MONITORED_ROOTS", "")
        return cls(
            api_endpoint=os.getenv("SENTINEL_AGENT_API_ENDPOINT", ""),
            token_endpoint=os.getenv("SENTINEL_AGENT_TOKEN_ENDPOINT", ""),
            client_id=os.getenv("SENTINEL_AGENT_CLIENT_ID", ""),
            device_id=uuid.UUID(os.getenv("SENTINEL_AGENT_DEVICE_ID", "")),
            certificate_path=Path(os.getenv("SENTINEL_AGENT_CERTIFICATE", "")),
            private_key_path=Path(os.getenv("SENTINEL_AGENT_PRIVATE_KEY", "")),
            checkpoint_path=Path(os.getenv("SENTINEL_AGENT_CHECKPOINT", str(program_data / "agent-state.json"))),
            log_path=Path(os.getenv("SENTINEL_AGENT_LOG", str(program_data / "agent.log"))),
            scope=os.getenv("SENTINEL_AGENT_SCOPE", "endpoint:write"),
            poll_seconds=int(os.getenv("SENTINEL_AGENT_POLL_SECONDS", "5")),
            health_seconds=int(os.getenv("SENTINEL_AGENT_HEALTH_SECONDS", "60")),
            monitored_roots=tuple(root.strip() for root in root_values.split(";") if root.strip()),
        )

    def validate(self) -> None:
        api = urlparse(self.api_endpoint)
        token = urlparse(self.token_endpoint)
        if api.scheme != "https" or token.scheme != "https":
            raise ValueError("SENTINEL API and token endpoints must use HTTPS")
        if (
            not api.netloc
            or api.path.rstrip("/") != "/api/v1/endpoint-events"
            or api.query
            or api.fragment
        ):
            raise ValueError("SENTINEL_AGENT_API_ENDPOINT must end in /api/v1/endpoint-events")
        if not token.netloc or not self.client_id or self.scope != "endpoint:write":
            raise ValueError("Token endpoint, client ID, and scope are required")
        if self.device_id.int == 0:
            raise ValueError("A registered device UUID is required")
        if not self.certificate_path.is_file() or not self.private_key_path.is_file():
            raise ValueError("The device mTLS certificate and private key files must exist")
        if not 1 <= self.poll_seconds <= 300:
            raise ValueError("Poll interval must be from 1 to 300 seconds")
        if not 15 <= self.health_seconds <= 3600:
            raise ValueError("Health interval must be from 15 to 3600 seconds")
        for root in self.monitored_roots:
            if len(root) < 3 or root[1:3] != ":\\":
                raise ValueError(f"Monitored root must be an absolute drive path: {root}")
            if ntpath.normpath(root).casefold() == (root[:2] + "\\").casefold():
                raise ValueError("A monitored root must be a scoped company directory, not a whole drive")
            if any(character in root for character in "*?\"<>|"):
                raise ValueError(f"Monitored root contains an invalid path character: {root}")


def load_config() -> AgentConfig:
    config = AgentConfig.from_env()
    config.validate()
    return config
