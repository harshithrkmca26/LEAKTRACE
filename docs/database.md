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
  FILE_CLASSIFICATIONS ||--o{ FILE_ACTIVITY : classifies
  DLP_POLICIES ||--o{ SECURITY_ALERTS : triggers
  EMPLOYEES ||--o{ SECURITY_ALERTS : concerns
  DEVICES ||--o{ SECURITY_ALERTS : concerns
  FORENSIC_CASES ||--o{ FORENSIC_EVIDENCE : contains
  ENDPOINT_EVENTS ||--o{ FORENSIC_EVIDENCE : supports
  FORENSIC_EVIDENCE ||--o{ EVIDENCE_CUSTODY : tracks
  APPROVED_DESTINATIONS ||--o{ FILE_SHARING_EVENTS : destination
  EMPLOYEES ||--o{ SHARING_APPROVAL_REQUESTS : requests
  FILE_SHARING_EVENTS ||--o{ SHARING_APPROVAL_REQUESTS : reviewed
```

## Planned normalized tables

| Area | Tables |
| --- | --- |
| Identity and RBAC | `departments`, `employees`, `domain_accounts`, `roles`, `permissions`, `employee_roles`, `role_permissions` |
| Devices and sessions | `devices`, `monitoring_agent_status`, `employee_sessions`, `authentication_logs`, `otp_verification_logs` (metadata only; preferably IdP outcome reference) |
| Telemetry | `endpoint_events`, `file_activity`, `application_activity` |
| DLP | `file_classifications`, `file_access_permissions`, `dlp_policies`, `file_sharing_events`, `approved_destinations`, `sharing_approval_requests` |
| Response | `security_alerts`, `forensic_cases`, `forensic_evidence`, `evidence_chain_of_custody`, `administrator_audit_logs` |

All events preserve source timestamps separately from server-received timestamps. External IdP event details are references/metadata, not credentials. Event payload schemas are versioned and bounded. Retention and partitioning must be set from approved organizational policy before production rollout.

Migrations `0001` and `0002` cover the foundation plus external domain-account mapping, authentication outcomes, and employee sessions. The remaining tables are staged in the roadmap and must be added with follow-on migrations before their APIs are enabled.
