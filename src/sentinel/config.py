"""Environment-backed configuration. Secrets are supplied by the deployment."""

from dataclasses import dataclass
import os


@dataclass(frozen=True)
class Settings:
    database_url: str | None
    oidc_jwks_url: str | None
    oidc_issuer: str | None
    oidc_audience: str | None
    oidc_mfa_amr: frozenset[str]
    session_max_hours: int
    api_prefix: str = "/api/v1"

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=os.getenv("SENTINEL_DATABASE_URL"),
            oidc_jwks_url=os.getenv("SENTINEL_OIDC_JWKS_URL"),
            oidc_issuer=os.getenv("SENTINEL_OIDC_ISSUER"),
            oidc_audience=os.getenv("SENTINEL_OIDC_AUDIENCE"),
            oidc_mfa_amr=frozenset(
                value.strip() for value in os.getenv("SENTINEL_OIDC_MFA_AMR", "mfa").split(",") if value.strip()
            ),
            session_max_hours=int(os.getenv("SENTINEL_SESSION_MAX_HOURS", "8")),
        )

    @property
    def oidc_configured(self) -> bool:
        return (
            all((self.oidc_jwks_url, self.oidc_issuer, self.oidc_audience))
            and bool(self.oidc_mfa_amr)
            and self.oidc_jwks_url.startswith("https://")
            and self.oidc_issuer.startswith("https://")
        )

    def __post_init__(self) -> None:
        if not 1 <= self.session_max_hours <= 168:
            raise ValueError("SENTINEL_SESSION_MAX_HOURS must be between 1 and 168")


settings = Settings.from_env()
