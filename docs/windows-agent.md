# Windows endpoint agent

## Implemented scope

The visible Windows service reads the built-in **Security** event channel and transmits only these allowlisted event IDs:

| Event ID | API event type | Collected fields |
| --- | --- | --- |
| 4624 | `logon.success` | Target SID, logon type, event/record IDs |
| 4625 | `logon.failure` | Target SID, logon type, status/substatus, event/record IDs |
| 4634 | `logoff` | Target SID, logon type, event/record IDs |
| 1102 | `audit.log_cleared` | Event/record IDs; indicates the Security audit log was cleared |
| 4663 | `file.access` | SID, object type/path, access mask, process ID/path; only under configured roots |
| 4688 | `application.start` | Creator SID, new process ID/path, creator process ID |

It does not collect usernames, command lines, screenshots, keystrokes, browser history, or private messages. It does not enable Windows audit policy, change SACLs, perform file enforcement, or accept commands from the server. File events are sent only when their object path is beneath an explicitly configured monitored root. Other events in the Security channel are read to advance the event-log checkpoint, then discarded locally.

Windows creates event 4663 only when the corresponding object has an applicable SACL. Microsoft notes that default file-system SACLs produce no audit events and recommends a defined file-monitoring policy before enabling it. Enable `Audit File System` selectively and configure SACLs only on approved company directories; the agent adds a second path filter. [Microsoft: Audit File System](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-system), [Microsoft: Event 4663](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663)

Events 4624, 4625, and 4634 are Windows logon/logoff records; 4688 is process creation. The agent deliberately omits the 4688 command line. [Microsoft: Audit Logon events](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-audit-logon-events), [Microsoft: Event 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)

## Configuration

The service reads these machine-level environment variables at startup:

- `SENTINEL_AGENT_API_ENDPOINT` — HTTPS endpoint ending in `/api/v1/endpoint-events`.
- `SENTINEL_AGENT_TOKEN_ENDPOINT` — HTTPS OAuth token endpoint configured for mutual-TLS client authentication.
- `SENTINEL_AGENT_CLIENT_ID` — device workload client ID registered with the IdP.
- `SENTINEL_AGENT_DEVICE_ID` — pre-enrolled device UUID from SENTINEL's `devices` table.
- `SENTINEL_AGENT_CERTIFICATE` and `SENTINEL_AGENT_PRIVATE_KEY` — client certificate/key paths. Protect the private key ACL for the service identity only; do not use a user password or client secret.
- `SENTINEL_AGENT_SCOPE` — must be `endpoint:write`.
- `SENTINEL_AGENT_MONITORED_ROOTS` — optional semicolon-separated absolute paths, such as `C:\Company\Finance;D:\Company\Projects`. No configured roots means no 4663 file events are sent.
- `SENTINEL_AGENT_POLL_SECONDS` — 1–300 seconds, default 5.
- `SENTINEL_AGENT_HEALTH_SECONDS` — 15–3600 seconds, default 60.
- `SENTINEL_AGENT_CHECKPOINT` — local state path; default `%ProgramData%\SENTINEL\agent-state.json`.
- `SENTINEL_AGENT_LOG` — local rotating log path; default `%ProgramData%\SENTINEL\agent.log`.

The IdP must issue a signed device access token with `client_type=device`, the exact enrolled `device_id`, the `endpoint:write` scope, `sub`, `iss`, `aud`, `iat`, and `exp`. The API rejects device identities that do not match an enrolled device. The agent does not request or store employee credentials.

## Install and run

Install the package and its Windows dependency in an approved software deployment process:

```powershell
python -m pip install .
python -m sentinel_agent.service install --startup auto
python -m sentinel_agent.service start
```

Check **Services** for “SENTINEL Endpoint Security Monitor” and review the local log at the configured path. For foreground troubleshooting, use `sentinel-agent` in an administrator-approved console. Stop or remove the service through the normal Service Control Manager commands:

```powershell
python -m sentinel_agent.service stop
python -m sentinel_agent.service remove
```

Configure the service to run as an organization-managed, least-privilege service identity with read access to the Security channel and write access only to its checkpoint/log directory. Do not grant local administrator rights as a shortcut. The organization must establish its approved Security-log access policy before installation.

## Operational limits

- The first run records the newest Security record as a baseline; it does not upload pre-enrollment history.
- The reader requests new records in bounded forward batches, validates record ID reuse against the last timestamp/event ID, persists checkpoints atomically, retries event delivery idempotently, and reports a detected reset/rollover gap as an `agent.health` event.
- API health events are currently stored as endpoint events; there is not yet a dedicated agent-health dashboard or automatic offline alert.
- User SIDs are not yet mapped to SENTINEL employee IDs. The backend therefore stores these events with the authenticated device but leaves employee association empty.
- This agent does not collect file downloads/uploads, browser/cloud/email transfers, USB transfers outside the audited configured paths, file deletions that cannot be reliably path-correlated, or arbitrary application command lines.
- Signed software update verification and enterprise enrollment/revocation automation remain deployment gates.
