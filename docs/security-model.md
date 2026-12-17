# Security model and implementation limits

## Identity and authorization

- Enterprise IdP is authoritative. SENTINEL does not store domain passwords or OTP seeds.
- API JWT validation requires configured HTTPS JWKS URL and issuer plus an audience. Missing or non-HTTPS values cause protected operations to fail closed.
- Human access tokens must carry a trusted `amr` value configured to indicate MFA; device workload identities use a separate telemetry scope.
- User roles must come from a trusted, configured claim mapping; arbitrary client-submitted roles are never accepted.
- Device tokens use a separate device identity and telemetry-only scope. User tokens cannot impersonate devices.
- A monitored SENTINEL session is required for protected administrator routes; it is bound to the token issuer and subject and has a configurable absolute lifetime. A session ID alone is not an authentication credential.

## Data handling

- Minimize collected data to approved company resources and security-relevant events.
- Preserve source and receive timestamps separately.
- Use TLS for API/database connections and encrypted managed secrets/backups in deployment.
- Hash-chain audit entries in transaction order. Restrict database update/delete privileges and add an independent immutable anchor in production.
- Define retention before collection and audit evidence access/export.

## Monitoring boundaries

The intended endpoint service must be visible, documented, limited to enrolled company-owned Windows devices and authorized company resources, and removable by administrators. It must not collect keystrokes, screenshots, personal messages, or activity outside configured scope. This repository currently contains no Windows collection agent and therefore makes no claim that endpoint activity is being monitored.

## Operational controls not yet implemented

Rate limiting, CSRF/session-cookie controls, API gateway/WAF policy, secret rotation, dependency scanning, backup encryption, external audit anchoring, SIEM forwarding, agent code signing, Windows service packaging, retention enforcement, and production threat-model review remain release requirements.

IdP token-signature failures are rejected before session creation. This increment records only verified session-start outcomes; provider-side failed password/MFA attempts still need an authorized IdP log integration. Employee/domain-account provisioning is not exposed as an API yet, so mappings must be created through an approved administrative process before users can start sessions.
