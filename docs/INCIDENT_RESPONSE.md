# Incident Response

Status: design document from Phase 0 (revision 5). What is built today, with proof, is in PROJECT_STATUS.md.

## Severity
| Level | Meaning | First response target |
|---|---|---|
| SEV1 | Cross-tenant exposure, unauthorised write, leaked live secret | Immediately |
| SEV2 | Security control failing without known exposure | Same day |
| SEV3 | Limited defect or blocked attack worth review | 3 working days |

## Steps
Detect, record, contain, preserve evidence, assess scope from audit records, eradicate, recover, notify, add a regression test, write a blameless review. Legal notification duties and deadlines depend on jurisdiction and contract; confirm them with a qualified adviser before any real customer.

## Switches that must exist
Disable a tenant; revoke all sessions; disable a tool or agent version; pause the executor; stop all tracing; rotate each secret; suspend one user's privileged permissions; cancel a pending MFA reset; freeze audit export.

Built today: revoking all sessions of one user, a `disabled` status for a user and a `suspended` status for a tenant (set directly in the database, there is no screen), cancelling a pending MFA reset, the automatic pause of high and critical executions when anchoring fails, and stopping tracing by setting NEXUS_LANGSMITH_POLICY=off and restarting. The other switches are not built yet.

## Playbooks
| Event | Contain | Recover |
|---|---|---|
| Cross-tenant or department exposure | Disable the path | Identify rows and readers, fix policy, test, notify |
| Secret or private data in LangSmith or logs | Stop tracing | Rotate, request deletion, verify after the deletion job |
| Unauthorised or duplicate action | Pause executor | Reconcile real state, reverse if possible |
| Execution state unknown | Block further actions on that target | Check downstream, record a human decision |
| Injection through a document | Quarantine document | Cancel dependent approvals, review runs |
| Poisoned checkpoint | Invalidate threads | Rotate database credentials, restore |
| Account takeover or stuffing | Block sources, revoke sessions | Reset credentials and MFA |
| Vulnerable or malicious dependency | Freeze releases | Pin, rebuild, rotate CI secrets |
| Audit chain fails verification or mismatches an anchor | Freeze export, preserve database and anchors, stop writes if the chain forks | Find the first bad sequence number, compare with the independent backup, restore, rotate audit key and database credentials, notify |
| Anchor writes failing, or signing key suspected compromised | Pause high and critical executions after 6 hours; revoke the key | Fix storage or rotate key, mark the window, compare with backups and earlier anchors, re-anchor |
| Backup missing, unreadable or exposed | Fix or stop the job; rotate the backup key if exposed | Take a fresh backup, test a restore, assess exposure |
| Recovery code or MFA reset used on a privileged account | Suspend privileged permissions, revoke sessions, cancel the pending reset | Review actions since, cancel affected approvals, re-enrol TOTP |

## Roles
With one developer, one person holds commander, responder and communicator roles. That is a stated limitation; naming a backup contact is a release blocker before any real customer (see the release checklist).

## Exercises
Tabletop exercises: Phase 5 (duplicate execution), Phase 7 (audit tampering), Phase 8 (data in traces). Restore from backup is tested from Phase 1 on the development stack and again in Phase 9 on staging.

## Security alerts
How alerts from scanners, advisories, monitoring and the audit verifier are received, triaged and mapped to the severity table is in OPERATIONAL_SECURITY.md.
