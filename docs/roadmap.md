# Development roadmap

## Current state

Phase 1 audit is complete. Backend foundations and the first identity/session lifecycle are implemented. No enterprise integration credentials or target environment were present, so database and IdP integration remain unverified.

## Phases

1. **Repository audit and architecture** — complete: baseline report, trust boundaries, ER model, folder layout, and staged scope documented.
2. **Backend and data foundation** — in progress: FastAPI shell, external OIDC token validation, SQLAlchemy models, Alembic migrations, event ingestion contract, tamper-evident audit chain, and advisory DLP evaluation core.
3. **Identity, RBAC, and sessions** — partially implemented: trusted issuer/subject-to-employee mapping, MFA claim enforcement, session start/logout/history, Idempotency-Key handling, role-gated administrator session revocation, and session gating for protected admin APIs. Remaining: IdP sign-in front end, provisioning workflows, IdP failure-event import, rate limiting, lockout policy, device/session association, and provider-specific role/claim integration tests.
4. **Windows agent** — implement visible service, managed enrollment, Windows Event Log collection, process creation audit ingestion, path-scoped file telemetry, health, signing/update path, and uninstall/revocation. Requires Windows test hosts and approved monitoring scope.
5. **DLP** — add classification/policy tables and evaluation, approvals, and adapters for actual endpoint/email/cloud controls. Test each enforcement outcome; keep detection-only status explicit.
6. **Forensics** — cases, evidence references/hashes, custody events, integrity verification, and scoped exports. Anchor audit heads externally.
7. **SOC frontend and reports** — React/TypeScript UI backed only by live APIs, server-side scoped filtering, CSV/PDF output, accessibility, and operational views.
8. **Security and integration validation** — unit/integration/security/performance tests, Windows compatibility tests, threat-model review, and remediation.
9. **Deployment and operations** — Windows Server/PostgreSQL deployment, secrets, TLS, backups/recovery, retention, SIEM, monitoring, and incident runbooks.

## Release gates

- No production authentication until IdP signature, issuer, audience, expiry, and role mapping are configured and verified.
- No endpoint telemetry claims until a visible enrolled Windows agent is installed and receiving source events.
- No DLP block claim until an enforcement system confirms the block.
- No evidence-export launch until case-scoped authorization, access audit, and integrity verification pass.
- No production release until applicable privacy notice, retention, legal review, backups, and recovery procedures are approved.
