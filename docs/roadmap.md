# Development roadmap

## Current state

Phase 1 audit is complete. Backend foundations and the first identity/session lifecycle are implemented. No enterprise integration credentials or target environment were present, so database and IdP integration remain unverified.

## Phases

1. **Repository audit and architecture** — complete: baseline report, trust boundaries, ER model, folder layout, and staged scope documented.
2. **Backend and data foundation** — in progress: FastAPI shell, external OIDC token validation, SQLAlchemy models, Alembic migrations, event ingestion contract, tamper-evident audit chain, and advisory DLP evaluation core.
3. **Identity, RBAC, and sessions** — partially implemented: trusted issuer/subject-to-employee mapping, MFA claim enforcement, session start/logout/history, Idempotency-Key handling, role-gated administrator session revocation, and session gating for protected admin APIs. Remaining: IdP sign-in front end, provisioning workflows, IdP failure-event import, rate limiting, lockout policy, device/session association, and provider-specific role/claim integration tests.
4. **Windows agent** — partially implemented: visible Windows Service and foreground mode, mTLS client-credentials token exchange, allowlisted Security event collection (1102/4624/4625/4634/4663/4688), monitored-root file path filter, local checkpointing, and API health events. Remaining: managed enrollment/revocation, SID-to-employee mapping, dedicated agent health state/alerts, signed updates, supported file deletion correlation, and validation on approved managed Windows test devices.
5. **DLP** — partially implemented: persisted per-device file classifications, priority-based policy administration, approved destinations, idempotent pre-transfer evaluations, approval review, denied-assessment alerts, and audit-chain records. Every evaluation is explicitly `NOT_ENFORCED`. Remaining: vendor-supported endpoint/email/cloud control-point adapters, integration and policy tests against PostgreSQL, and confirmation from each control point before claiming an actual block.
6. **Forensics** — partially implemented: scoped cases and investigator assignments, immutable evidence manifests, endpoint-event snapshots, per-evidence hash-chained custody, manifest/custody integrity checks, access auditing, and JSON manifest export. Remaining: controlled evidence-object storage and byte-level verification, PDF/CSV reports, PostgreSQL integration tests, and external anchoring of audit/custody heads.
7. **SOC frontend and reports** — React/TypeScript UI backed only by live APIs, server-side scoped filtering, CSV/PDF output, accessibility, and operational views.
8. **Security and integration validation** — unit/integration/security/performance tests, Windows compatibility tests, threat-model review, and remediation.
9. **Deployment and operations** — Windows Server/PostgreSQL deployment, secrets, TLS, backups/recovery, retention, SIEM, monitoring, and incident runbooks.

## Release gates

- No production authentication until IdP signature, issuer, audience, expiry, and role mapping are configured and verified.
- No endpoint telemetry claims until a visible enrolled Windows agent is installed and receiving source events.
- No DLP block claim until an enforcement system confirms the block.
- No evidence-export launch until case-scoped authorization, access audit, and integrity verification pass.
- No production release until applicable privacy notice, retention, legal review, backups, and recovery procedures are approved.
