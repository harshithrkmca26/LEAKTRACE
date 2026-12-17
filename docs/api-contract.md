# Initial API contract

Base path: `/api/v1`. Protected API routes require HTTPS and a bearer access token issued by the configured enterprise OIDC provider.

## Health

- `GET /health/live` — process liveness only.
- `GET /health/ready` — verifies database configuration and a PostgreSQL round trip; returns `503` when unavailable.

## Endpoint events

### `POST /api/v1/endpoint-events`

Requires a valid signed token with `client_type=device`, a UUID `device_id` claim, and the `endpoint:write` scope. Device must exist and have `status=enrolled`.

```json
{
  "source_event_id": "agent-event-000001",
  "event_type": "file.access",
  "occurred_at": "2026-12-17T10:30:00Z",
  "payload": {"source": "configured_windows_channel", "event_code": 4663}
}
```

Event type is lowercase and bounded. `occurred_at` must include a timezone. Payload must be valid JSON no larger than 64 KiB. Unknown fields are rejected. Employee attribution is intentionally omitted until a trusted Windows SID/domain-account mapping is implemented. `(device_id, source_event_id)` is idempotent: identical repeats return `200 already_received`; reuse with different content returns `409`. A newly inserted record and its audit-chain entry commit atomically and return `201 accepted`.

### `GET /api/v1/endpoint-events?limit=100`

Requires the trusted `security_admin` role claim and an active SENTINEL session supplied in `X-Sentinel-Session`. Limit is 1–500. This initial route does not provide department or case scope and is therefore deliberately withheld from investigator and manager roles until those filters are implemented.

## Employee sessions

All session routes require a valid human OIDC token with a provider-asserted MFA `amr` value. A matching `(issuer, subject)` record must be provisioned in `domain_accounts` and map to an active employee.

- `POST /api/v1/sessions` — starts a monitored session. Requires an `Idempotency-Key` UUID header. Retries with the same key return the existing active session. Absolute expiry defaults to 8 hours and is configurable. A verified but unprovisioned/disabled identity is denied and recorded in `authentication_logs` and the audit chain.
- `GET /api/v1/sessions/me?limit=50` — returns the caller’s own session history.
- `POST /api/v1/sessions/{session_id}/logout` — ends a session owned by the caller; repeated logout is safe.
- `GET /api/v1/sessions/active` — lists active sessions; requires the caller’s active session and `security_admin` role.
- `GET /api/v1/sessions/active/{session_id}` — views a session; same administrator requirement.
- `POST /api/v1/sessions/{session_id}/revoke` — terminates a session with a required reason; same administrator requirement. Every mutation is audit chained.

Protected administrator API routes require `X-Sentinel-Session`, and the session must match the signed token subject/issuer and belong to an active employee. Revocation therefore prevents subsequent protected API access with that session. This session identifier supplements the bearer token; it is not a replacement credential.

## Common failures

- `401`: missing or invalid bearer token.
- `403`: valid identity lacks role/scope, or device is not enrolled.
- `409`: source event identifier reused for a different event.
- `422`: invalid request body or idempotency key.
- `503`: required integration is not configured or database is unavailable.

The API does not expose login/password or OTP verification endpoints. User authentication and MFA occur at the configured enterprise IdP.
