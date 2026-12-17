# Initial backend setup

This guide covers the backend foundation only. See [windows-agent.md](windows-agent.md) for the agent build's scope and setup. Neither guide is a production rollout approval or DLP deployment guide.

## Requirements

- Python 3.12+
- A currently supported PostgreSQL release approved by the organization
- A trusted OIDC provider and registered API audience for protected routes
- TLS termination and a secret manager in the deployment environment

## Configuration

Set these environment variables through the deployment secret/configuration system:

- `SENTINEL_DATABASE_URL` — SQLAlchemy PostgreSQL URL, for example `postgresql+psycopg://...`; never commit credentials.
- `SENTINEL_OIDC_JWKS_URL` — HTTPS JWKS endpoint for the chosen provider.
- `SENTINEL_OIDC_ISSUER` — exact expected token issuer.
- `SENTINEL_OIDC_AUDIENCE` — exact API audience.
- `SENTINEL_OIDC_MFA_AMR` — comma-separated trusted OIDC `amr` values that indicate MFA; defaults to `mfa` and must match the selected provider's signed token claims.
- `SENTINEL_SESSION_MAX_HOURS` — absolute SENTINEL session lifetime from 1 to 168 hours; defaults to 8. Configure shorter periods where policy requires them.

No local user/password or OTP-secret configuration is supported. The IdP must enforce MFA and emit one of the configured signed `amr` values for human identities. Provider role and device-token claim mappings must be configured consistently with `docs/security-model.md` before enabling protected routes.

## Local developer start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
$env:SENTINEL_DATABASE_URL = "postgresql+psycopg://<user>:<password>@<host>/<database>"
$env:SENTINEL_OIDC_JWKS_URL = "https://<provider>/.well-known/jwks.json"
$env:SENTINEL_OIDC_ISSUER = "https://<provider>/"
$env:SENTINEL_OIDC_AUDIENCE = "sentinel-api"
alembic upgrade head
uvicorn sentinel.main:app --app-dir src --host 127.0.0.1 --port 8000
```

Provision DB credentials separately; the sample URL is a placeholder. Before exposing the API, terminate TLS at an approved gateway, restrict network access, and provision roles/devices through a controlled process. The migrations do not seed employee accounts or grant administrator roles. Before employees can start sessions, create their `employees` and `domain_accounts` mappings through an approved provisioning process and configure trusted IdP role claims (for example, `security_admin`). This increment does not include a user/domain-account provisioning API or a bootstrap administrator workflow.

## Backups and recovery

Backups, encryption, retention, restore testing, and incident recovery are not automated by this increment. Production rollout is blocked until the organization defines a backup policy, protects backups using managed encryption keys, and tests point-in-time recovery plus audit-chain verification. Anchor the latest audit hash outside the database on a scheduled basis to detect whole-database rewrites.
