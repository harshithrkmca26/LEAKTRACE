# SENTINEL — Enterprise Domain Security & Cyber Forensics Platform

SENTINEL is the enterprise security telemetry and forensic platform being built for authorized company-managed Windows devices. This repository started as a title-only README; the code and documentation now cover an initial API, identity/session foundation, advisory DLP evaluator, and visible Windows agent.

## Current implementation status

Implemented in this increment:

- Repository audit, architecture/trust-boundary documentation, normalized database ER diagram, phased roadmap, and proposed folder structure.
- FastAPI liveness and database readiness endpoints.
- Fail-closed external OIDC JWT validation with issuer, audience, signature, expiration, subject, and MFA claim checks for human identities.
- External issuer/subject mapping to provisioned employees; monitored session start, logout, and self-history; administrator session views and audited revocation.
- Active-session checks and absolute expiry on protected administrator APIs, bound to the token issuer and subject.
- Device-scoped, idempotent endpoint event ingestion with schema/time/payload bounds and enrolled-device validation.
- Visible Windows service and foreground agent for allowlisted Security events, mTLS device authentication, monitored-root file filtering, and local event-log checkpoints.
- PostgreSQL SQLAlchemy foundation models and Alembic migrations for departments, employees, domain identities, roles, sessions, devices, endpoint events, authentication records, and append-only hash-chain audit records.
- Pure SHA-256 hash-chain verification helper and unit tests.
- Deterministic DLP rule evaluation with fail-closed behavior when no policy matches; output is explicitly advisory and never says a transfer was blocked.
- Persisted DLP classifications, policy and approved-destination administration, pre-transfer assessment records, approval review, and alerts for denied assessments. Assessment events are immutable and report `NOT_ENFORCED` because no transfer control point is integrated.
- Scoped forensic cases with assigned-investigator access, immutable evidence manifests, endpoint-event snapshots, per-evidence hash-chained custody history, integrity checks, access auditing, and JSON manifest export.
- API contract and initial backend setup guide.

Not implemented yet: IdP login UI, employee/domain-account and device provisioning workflows, IdP failure-event import, signed agent updates and dedicated offline-agent alerts, supported transfer enforcement, broad SOC dashboards and reporting, external evidence-object storage and binary upload/download, PDF/CSV forensic exports, and production operations. The agent's Windows collection requires approved audit policy/SACL configuration and has not been validated against a managed company endpoint. DLP evaluation and recorded approvals do not block a file transfer. Forensic external-file references are metadata only; the API reports that referenced file bytes were not verified or included in exports.

## Start locally

See [docs/deployment.md](docs/deployment.md) for environment configuration and database setup. Install the project with `python -m pip install -e ".[dev]"`, configure PostgreSQL and OIDC variables, run `alembic upgrade head`, then start `uvicorn sentinel.main:app --app-dir src`. Protected endpoints remain unavailable until the trusted OIDC provider is configured.

## Documentation

- [Repository audit](docs/repository-audit.md)
- [Architecture](docs/architecture.md)
- [Database design and ER diagram](docs/database.md)
- [API contract](docs/api-contract.md)
- [Security model and limits](docs/security-model.md)
- [Development roadmap](docs/roadmap.md)
- [Project folder structure](docs/project-structure.md)
- [Backend setup](docs/deployment.md)
- [Windows agent setup and scope](docs/windows-agent.md)

## Checks

Run the unit suite with `python -m pytest`. The tests cover audit and evidence-chain hashing, DLP policy precedence, role/scope authorization, Windows event mapping, monitored-path filtering, checkpoint persistence, and mocked log-reader behavior. Database integration, live IdP verification, and service installation are not tested in this workspace.
