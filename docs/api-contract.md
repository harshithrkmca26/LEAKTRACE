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

## Data loss prevention assessments

Administrator routes below require a human OIDC token with the trusted `security_admin` role and an active `X-Sentinel-Session`.

- `PUT /api/v1/dlp/classifications/{device_id}` — assign or update a classification for an exact absolute Windows path on an enrolled device. An optional SHA-256 is recorded as supplied metadata; the API does not read the file to verify it.
- `GET /api/v1/dlp/classifications/{device_id}` — list classifications for a device.
- `GET`, `POST /api/v1/dlp/policies` and `PUT /api/v1/dlp/policies/{policy_id}` — view, create, and replace policy rules. A missing classification or missing matching policy fails closed to `DENY`.
- `GET`, `POST /api/v1/dlp/destinations` and `POST /api/v1/dlp/destinations/{destination_id}/disable` — manage approved channel/destination pairs. Expired or disabled destinations do not satisfy policies that require a registered destination.
- `GET /api/v1/dlp/approvals/pending` — list pending approval requests.
- `POST /api/v1/dlp/approvals/{approval_id}/decision` — approve or deny a pending request with a required reason. A decision is bound to the device, resource, classification, channel, destination, and currently selected policy.
- `GET /api/v1/dlp/alerts` — view alerts created for denied assessments.
- `POST /api/v1/dlp/evaluations` — device token with `client_type=device`, UUID `device_id`, and `endpoint:write` scope submits a pre-transfer evaluation. `source_request_id` is idempotent per device; identical retries return the original recorded result, while reuse with changed request data returns `409`. `REQUIRE_APPROVAL` creates a 24-hour pending request. A later evaluation may include that `approval_id` to get its reviewed recommendation.

Every evaluation is stored as an immutable `file_sharing_events` record with `assessment_type=pre_transfer_evaluation` and `enforcement_status=NOT_ENFORCED`. The API records a recommendation and approval workflow; it does not inspect, perform, prevent, or confirm a transfer. Do not interpret `ALLOW` or `DENY` as proof that a transfer proceeded or was blocked. Resource paths are retained in the classification and assessment tables for matching and review; audit-chain entries retain hashes instead of the path and destination values.

## Forensic cases and evidence

All forensic routes require a valid human token and active `X-Sentinel-Session`. `security_admin` can manage all cases. `forensic_investigator` can list and act only on cases assigned to the employee mapped from the token issuer and subject. Denied role and case-scope attempts are recorded in the audit chain.

- `POST /api/v1/forensics/cases` — security administrator creates a case and may assign up to 20 active, provisioned employees. The assignee also needs the `forensic_investigator` role claim to access it.
- `GET /api/v1/forensics/cases` and `GET /api/v1/forensics/cases/{case_id}` — list all cases for security administrators or assigned cases for investigators; every case view is audited.
- `PATCH /api/v1/forensics/cases/{case_id}/status` — update an accessible case to `open`, `investigating`, or `closed`. Closed cases cannot be reopened.
- `POST /api/v1/forensics/cases/{case_id}/assignments` and `DELETE /api/v1/forensics/cases/{case_id}/assignments/{employee_id}` — security administrators assign or revoke an investigator.
- `POST /api/v1/forensics/cases/{case_id}/evidence` — collect an `endpoint_event_snapshot`, `file_reference`, or `other_reference`. Event snapshots copy the immutable endpoint event into a canonical manifest. External references store metadata and a supplied SHA-256 claim only; this API does not upload or read the referenced file.
- `GET /api/v1/forensics/cases/{case_id}/evidence` and `GET /api/v1/forensics/evidence/{evidence_id}` — return scoped evidence metadata and manifest. Every evidence view is recorded in that evidence's custody chain and the global audit chain.
- `GET /api/v1/forensics/evidence/{evidence_id}/custody` — return custody entries and the chain check.
- `POST /api/v1/forensics/evidence/{evidence_id}/verify` — verify the stored manifest digest, its referenced immutable endpoint event (when present), and the custody hash chain. A `reference_only` result never verifies external artifact bytes.
- `GET /api/v1/forensics/cases/{case_id}/export` — return a case-scoped JSON manifest package with evidence manifests and custody history. The package reports if its evidence list was truncated by the requested limit. Binary artifacts are not included. The package digest is also recorded in the global audit chain.

Evidence records and custody entries are append-only at the database layer. The export digest is a checksum anchored in SENTINEL's database audit chain; no external signing or independent timestamp authority is configured yet.
