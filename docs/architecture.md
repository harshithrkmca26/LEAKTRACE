# SENTINEL architecture

## Trust boundaries and data flow

```mermaid
flowchart LR
  U[Employee browser] -->|OIDC Authorization Code + PKCE, MFA at IdP| IDP[Enterprise IdP / AD-backed]
  U -->|HTTPS + IdP access token| API[FastAPI security API]
  A[Visible enrolled Windows agent] -->|TLS + device workload token| API
  API -->|SQLAlchemy, TLS| DB[(PostgreSQL)]
  API --> AUD[Append-only audit chain]
  API --> ALERT[Alert and investigation services]
  SOC[Admin / SOC dashboard] -->|RBAC-protected API| API
  INV[Forensic investigator] -->|Case-scoped API| API
  API -. future integration .-> SIEM[Enterprise SIEM / notification provider]
  API -. future enforcement adapter .-> DLP[Approved endpoint / gateway controls]
```

## Component responsibilities

- **Identity provider:** authoritative employee identity, domain federation, MFA, account disablement, and user-session policy. SENTINEL validates signed access tokens; it does not handle employee passwords or generate a parallel OTP factor.
- **API:** validates issuer, audience, signature, expiry, role/scope, schema, and device identity; applies authorization in backend routes; persists events and admin actions transactionally.
- **Endpoint agent:** visible Windows Service and foreground troubleshooting mode; reads allowlisted Windows Security events, applies an additional configured-root filter to file events, authenticates with an mTLS-issued device token, and accepts no remote commands. Managed enrollment, signed updates, and a dedicated health dashboard remain future work.
- **PostgreSQL:** normalized operational records and immutable event/evidence metadata. Production must use managed credentials, TLS, encrypted backups, retention jobs, and restricted DB roles.
- **DLP enforcement (future phase):** policy evaluation plus vendor-supported endpoint, email, or cloud controls. A detection record is never labeled blocked unless an enforcement adapter returns verifiable success.
- **Forensics (partially implemented):** case assignments scope investigators; endpoint event snapshots and evidence manifests are immutable; custody entries are hash chained; evidence views and JSON manifest exports are audited. External object storage and byte-level verification remain future work.

## Authentication flow

1. User is redirected to the enterprise OIDC provider using Authorization Code + PKCE.
2. The provider authenticates against the organization's identity source and enforces configured MFA.
3. Browser sends the provider-issued access token to the API over TLS.
4. API validates signature via configured JWKS, issuer, audience, and time claims, then maps trusted claims to an application role.
5. API maps the trusted issuer and subject to an active, provisioned employee and starts a monitored application session. Provider-asserted MFA method values are required for human tokens. No endpoint accepts raw domain credentials or locally generated OTP values.
6. Protected administrator requests include the session identifier and are checked against the token subject, issuer, session state, and employee status. Logout or administrator revocation terminates that SENTINEL session and is recorded in the hash chain.

For agents, enroll each device through a controlled provisioning process, issue a device-bound identity, and restrict tokens to telemetry ingestion scopes. Agent enrollment, revocation, and certificate rotation are deployment prerequisites.

## Security properties and limits

- Role checks belong in the API. Investigator access is case-scoped; manager access is department-scoped; employee access is self-scoped.
- API requests are validated and bounded. Audit records are hash chained, but a database-local chain alone cannot prevent a privileged database operator from rewriting the entire history. Production should anchor periodic chain heads to an independently controlled immutable store or SIEM.
- No hidden capture, keylogging, screenshots, private-message collection, arbitrary remote shell, or covert persistence is in scope.
- Detection and enforcement are separate outcomes. “Blocked” requires a receipt from a configured control point.
- Employee notice, purpose limitation, retention, access reviews, and applicable Indian privacy/legal review are deployment requirements.
