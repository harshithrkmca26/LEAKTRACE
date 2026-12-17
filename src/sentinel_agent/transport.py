"""mTLS OAuth client-credentials and authenticated event delivery."""

from datetime import datetime, timedelta, timezone
from typing import Any

import requests

from sentinel_agent.config import AgentConfig


class AgentTransport:
    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.http = requests.Session()
        self._access_token: str | None = None
        self._expires_at = datetime.min.replace(tzinfo=timezone.utc)

    def _get_token(self, *, force: bool = False) -> str:
        now = datetime.now(timezone.utc)
        if not force and self._access_token and now + timedelta(seconds=30) < self._expires_at:
            return self._access_token
        response = self.http.post(
            self.config.token_endpoint,
            data={
                "grant_type": "client_credentials",
                "client_id": self.config.client_id,
                "scope": self.config.scope,
            },
            cert=(str(self.config.certificate_path), str(self.config.private_key_path)),
            timeout=(5, 20),
            verify=True,
        )
        response.raise_for_status()
        token_response = response.json()
        token = token_response.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Identity provider returned no access token")
        try:
            lifetime = max(60, int(token_response.get("expires_in", 300)))
        except (TypeError, ValueError):
            lifetime = 300
        self._access_token = token
        self._expires_at = now + timedelta(seconds=lifetime)
        return token

    def send_event(self, event: dict[str, Any]) -> None:
        for attempt in range(2):
            token = self._get_token(force=attempt > 0)
            response = self.http.post(
                self.config.api_endpoint,
                json=event,
                headers={"Authorization": f"Bearer {token}"},
                timeout=(5, 20),
                verify=True,
            )
            if response.status_code == 401 and attempt == 0:
                self._access_token = None
                continue
            response.raise_for_status()
            return
        raise RuntimeError("Telemetry request was rejected after refreshing the device token")
