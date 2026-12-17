# Database design

PostgreSQL is the production database. SQLAlchemy models use explicit foreign keys, constraints, JSONB for source-specific event details, and indexes on time, employee, device, and investigation lookups. No domain password, OTP secret, or reusable IdP credential is stored.

## Core entity relationship diagram

```mermaid
erDiagram
  DEPARTMENTS ||--o{ EMPLOYEES : groups
  EMPLOYEES ||--o{ DOMAIN_ACCOUNTS : maps
  EMPLOYEES ||--o{ EMPLOYEE_ROLES : assigned
  ROLES ||--o{ EMPLOYEE_ROLES : grants
  ROLES ||--o{ ROLE_PERMISSIONS : includes
  PERMISSIONS ||--o{ ROLE_PERMISSIONS : defines
  EMPLOYEES ||--o{ DEVICES : owns
  DEVICES ||--o{ EMPLOYEE_SESSIONS : records
  EMPLOYEES ||--o{ EMPLOYEE_SESSIONS : opens
  EMPLOYEES ||--o{ AUTHENTICATION_LOGS : logs
  DEVICES ||--o{ ENDPOINT_EVENTS : emits
  EMPLOYEES ||--o{ ENDPOINT_EVENTS : performs
  ENDPOINT_EVENTS ||--o| FILE_ACTIVITY : details
  ENDPOINT_EVENTS ||--o| APPLICATION_ACTIVITY : details
  DEVICES ||--o{ FILE_CLASSIFICATIONS : scopes
  DLP_POLICIES ||--o{ FILE_SHARING_EVENTS : evaluates
  FILE_SHARING_EVENTS ||--o{ SECURITY_ALERTS : triggers
  EMPLOYEES ||--o{ SECURITY_ALERTS : concerns
  DEVICES ||--o{ SECURITY_ALERTS : concerns
  FORENSIC_CASES ||--o{ FORENSIC_CASE_ASSIGNMENTS : scopes
  EMPLOYEES ||--o{ FORENSIC_CASE_ASSIGNMENTS : assigned
  FORENSIC_CASES ||--o{ FORENSIC_EVIDENCE : contains
  EMPLOYEES ||--o{ FORENSIC_EVIDENCE : associated
  DEVICES ||--o{ FORENSIC_EVIDENCE : sourced
  ENDPOINT_EVENTS ||--o{ FORENSIC_EVIDENCE : supports
  FORENSIC_EVIDENCE ||--o{ EVIDENCE_CHAIN_OF_CUSTODY : tracks
  FILE_SHARING_EVENTS ||--o| SHARING_APPROVAL_REQUESTS : may_require
```

## Planned normalized tables

| Area | Tables |
| --- | --- |
| Identity and RBAC | `departments`, `employees`, `domain_accounts`, `roles`, `permissions`, `employee_roles`, `role_permissions` |
| Devices and sessions | `devices`, `monitoring_agent_status`, `employee_sessions`, `authentication_logs`, `otp_verification_logs` (metadata only; preferably IdP outcome reference) |
| Telemetry | `endpoint_events`, `file_activity`, `application_activity` |
| DLP | `file_classifications`, `dlp_policies`, `file_sharing_events`, `approved_destinations`, `sharing_approval_requests` |
| Response | `security_alerts`, `forensic_cases`, `forensic_case_assignments`, `forensic_evidence`, `evidence_chain_of_custody`, `administrator_audit_logs` |

All events preserve source timestamps separately from server-received timestamps. External IdP event details are references/metadata, not credentials. Event payload schemas are versioned and bounded. Retention and partitioning must be set from approved organizational policy before production rollout.

Migrations `0001` and `0002` cover the foundation plus external domain-account mapping, authentication outcomes, and employee sessions. Migration `0003` adds DLP classifications, policies, destinations, immutable evaluation events, approval requests, and alerts. Migration `0004` adds scoped cases, assignments, immutable evidence manifests, and append-only custody entries. The evaluation-event/approval-request reference is deferred so both can be committed atomically. Forensic file references do not store artifact bytes, so a manifest digest does not establish the integrity of an external object unless a trusted storage integration supplies and verifies it.
