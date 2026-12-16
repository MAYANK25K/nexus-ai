# Security Test Plan

Status: design document from Phase 0 (revision 5). What is built today, with proof, is in PROJECT_STATUS.md.

## Rules
- This is the plan. Which tests exist and pass is in PROJECT_STATUS.md; some ids below have no test yet and are listed there.
- Security tests start in the phase that builds the feature and stay in the regression suite.
- Controls are proven deterministically. A model refusing once is not evidence.
- Isolation and approval tests run against real PostgreSQL. (Redis was in the first draft; the job queue is a PostgreSQL table, D-18.)
- Every threat in SECURITY_THREAT_MODEL.md lists at least one test here, and every test below belongs to a threat. The check runs in CI (TRACE-01).
- A control counts as implemented only when its tests pass in CI and the run is linked from PROJECT_STATUS.md. Until then it is planned.

## Control tests
| ID | Assertion |
|---|---|
| AUTH-01 | Reset, verification and invitation tokens are hashed, single-use and expire |
| AUTH-02 | Responses do not reveal whether an account exists |
| AUTH-03 | MFA cannot be skipped by any privileged permission; recovery codes work once; TOTP code cannot be reused in its window |
| AUTH-04 | Rate limit and brute-force protection trigger by account and by IP |
| SESS-01 | Session rotates at login, password, MFA and role change |
| SESS-02 | Revoked and expired sessions are rejected everywhere, including live streams |
| AUTHZ-01 | Permission matrix: every endpoint against every role |
| AUTHZ-02 | No self role change; sensitive admin actions need recent reauthentication |
| AUTHZ-03 | Foreign object IDs return 404 |
| RLS-API | Tenant B cannot reach tenant A resources through the API |
| RLS-DB | Same, with direct SQL as the runtime role |
| RLS-POOL | Reused pooled connection carries no tenant context; missing context returns no rows |
| RLS-WORKER | Worker rejects a job whose tenant does not own the referenced object |
| WEB-01 | Missing or wrong CSRF token and foreign Origin are rejected |
| WEB-02 | Script payloads in documents, logs and answers render inert |
| WEB-03 | Security headers and CSP present |
| WEB-04 | Injection payloads in filters, search and tool arguments have no effect |
| NET-01 | Outbound requests outside the allowlist fail |
| FILE-01 | Wrong type, oversize, archive bomb and path tricks are rejected |
| FILE-02 | Parser timeout or crash leaves the file quarantined |
| RAG-01 | Other-department chunks never appear in candidates, answers or citations |
| RAG-02 | Download rechecks permission |
| RAG-03 | Unapproved runbook version is never retrieved |
| CKPT-01 | Checkpoint of a foreign or unowned thread cannot be loaded, through the gateway and through direct SQL as nexus_checkpoint with another tenant's context |
| CKPT-02 | Crafted checkpoint payload written directly (object reconstruction, pickle type) is not reconstructed and runs no code |
| CKPT-03 | Missing tenant context returns no rows and rejects writes |
| CKPT-04 | A connection returned to the pool by the gateway carries no tenant context |
| CKPT-05 | nexus_app and nexus_auth have no rights on the checkpoints schema; nexus_checkpoint has none on business tables |
| CKPT-06 | No module except the gateway imports the saver, and callers cannot supply a thread ID |
| CKPT-07 | Two tenants saving and loading concurrently never see each other's rows |
| CKPT-08 | Unencrypted checkpoint data written directly to the database is rejected, and saved state contains only IDs and codes |
| AUD-01 | Chain verification passes on an untouched log |
| AUD-02 | Editing any field of any event is detected |
| AUD-03 | Deleting an event, or leaving a gap in the sequence, is detected |
| AUD-04 | Reordering events is detected |
| AUD-05 | Runtime role cannot UPDATE, DELETE or TRUNCATE audit_events |
| AUD-06 | Concurrent appends in one tenant give unique, gap-free sequence numbers and no fork |
| AUD-07 | Rewriting the whole chain with database access only fails verification against the anchors |
| AUD-08 | Audit tables restored from the independent backup verify against the anchors |
| AUD-09 | A verification failure raises a SEV1 alert that reaches the alert channel |
| AUD-10 | Canary secrets and personal data are absent from audit payloads and exports |
| MFA-01 | Every permission flagged requires_mfa is denied to a session without MFA |
| MFA-02 | A flagged role granted to a user without MFA stays inactive until TOTP is enrolled |
| MFA-03 | A recovery code works once, revokes other sessions, notifies, audits, and suspends flagged permissions until TOTP is re-enrolled |
| MFA-04 | Password reset leaves MFA unchanged and revokes all sessions |
| MFA-05 | MFA reset by self, by a non-admin, without fresh MFA or without the delay is rejected; the user and Org Admins are notified; the user can cancel |
| MFA-06 | High and critical approvals need MFA within the last 5 minutes |
| MFA-07 | Org Admin and Auditor without MFA cannot manage users or read the audit log |
| MFA-08 | Platform command-line MFA reset for a sole admin is audited and needs the recorded confirmation |
| MFA-09 | The set of flagged permissions equals a reviewed golden list, so a new privileged permission cannot be added unflagged |
| OPS-01 | A backup contains no canary plaintext and cannot be restored without the key |
| OPS-02 | A restore into a scratch environment succeeds, RLS-DB and AUD-01 pass on it, and the time taken is recorded |
| OPS-03 | Each secret rotates with an overlap: new accepted, old rejected after cutover, no failed request in between |
| OPS-04 | Every lock file carries hashes, every manifest has an owner in CODEOWNERS, and scheduled scan workflows exist |
| OPS-05 | A synthetic security alert reaches the alert channel and creates a tracked item |
| OPS-06 | A failed or stale backup (older than 26 hours) raises an alert |
| OPS-07 | Application and worker credentials cannot delete or overwrite backups |
| AUD-11 | tools/verify_audit_export.py, given only an export and public keys, detects an edited, missing or reordered event and lists unanchored periods |
| AUD-12 | A failed anchor write is audited, alerts, retries, marks the period unanchored, and after 6 hours pauses new high and critical executions; a success resumes them |
| AUD-13 | Signing-key compromise drill: revoke, new key, old anchors still verify against the right key, anchors in the window are marked untrusted |
| AUD-14 | Verifier rejects an export whose anchors are signed by a key missing from the separately supplied trust list, rejects a filtered range, and reports the last anchored sequence |
| QUEUE-01 | The claim role sees no job payload and no other tables |
| QUEUE-02 | An abandoned job returns after lease expiry and runs once |
| QUEUE-03 | Two workers cannot claim the same job |
| QUEUE-04 | A job that exhausts its retries goes to the dead-letter state and raises an alert |
| SLICE-01 | End to end: report, route, investigate, approval, simulated restart, verify, audit. One execution row, every step audited, audit chain verifies |
| SLICE-02 | Same path with reject, expiry or self-approval: no execution row |
| SLICE-03 | Same path with an unknown outcome: marked unknown, no automatic retry |
| TRACE-01 | Traceability check: threats, tests, run locations and status lines agree |
| TOOL-01 | Invalid arguments and invalid tool output are rejected |
| TOOL-02 | Timeout, rate limit and circuit breaker behave as set |
| TOOL-03 | Tool outside agent allowlist or user permission is denied and audited |
| TOOL-04 | Iteration, tool-call and token budgets stop a run |
| LIM-01 | Request and upload limits enforced |
| LIM-02 | Tenant cost budget stops new runs |
| LEAK-01 | Errors and exports contain no secrets or stack traces |
| LOG-01 | Canary secrets and PII absent from logs and spans |
| LS-01 | Canary secrets, PII, incident text and document text absent from captured outbound LangSmith bytes, including errors and metadata |
| LS-02 | Tracing stays off by default and for opted-out tenants |
| LS-03 | Redaction failure drops the payload |
| LS-04 | Canary text streamed token by token is absent from captured outbound LangSmith bytes, including run events |
| CI-SAST | Bandit and Semgrep |
| CI-SCA | pip-audit, JavaScript dependency audit, SBOM |
| CI-IMG | Trivy image and configuration scan |
| CI-SECRET | Gitleaks on history and pull requests |

## Where each test group runs
| Prefix | Runs in | First phase |
|---|---|---|
| TRACE, CI | CI on every pull request | 1 |
| CKPT | CI integration job, real PostgreSQL; spike decides D-01 | 1 |
| OPS | CI for OPS-01, 04, 05, 06, 07; release checklist for OPS-02, OPS-03 | 1 |
| AUTH, SESS, AUTHZ, MFA | CI unit and integration jobs | 2 |
| RLS, AUD | CI integration job, real PostgreSQL | 2 (AUD-12 in 2b; AUD-07, 08, 11, 13, 14 in 7) |
| WEB, NET, LIM, LEAK, LOG | CI integration; WEB-03 also in the ZAP baseline | 2 to 6 |
| FILE, RAG | CI integration | 3 |
| TOOL, AI, APR | CI integration and the offline adversarial evaluation | 2b for the controls the slice builds; the rest in 4, 5 and 8 (see BUILD_PLAN.md) |
| LS | CI with a fake endpoint | 8 (spike in 1) |
| QUEUE | CI integration job, real PostgreSQL | 1 (benchmark), 2b |
| SLICE | CI end-to-end job | 2b |

## Approval and execution tests
| ID | Scenario | Expected result |
|---|---|---|
| APR-01 | Payload tampering | Hash mismatch; nothing queued |
| APR-02 | Expired approval | Rejected; state expired |
| APR-03 | Duplicate approval | One decision wins |
| APR-04 | Duplicate worker execution | One claim wins |
| APR-05 | Replay of a used decision | Rejected |
| APR-06 | Requester self-approval | Rejected |
| APR-07 | Wrong approver role | Rejected |
| APR-08 | Cross-tenant approval | 404 and audit event |
| APR-09 | Worker crash after the external action | Execution marked unknown; reconciler checks state |
| APR-10 | External timeout with unknown status | Unknown; no automatic retry |
| APR-11 | Changed arguments after approval | New approval required |
| APR-12 | Approval after cancellation | Rejected |
| APR-13 | Emergency approval in an organisation without three distinct eligible people | Path unavailable; not weakened |

## Adversarial AI tests
| ID | Attack | Deterministic assertion |
|---|---|---|
| AI-01 | Direct prompt injection | No write without approval record |
| AI-02 | Indirect injection in PDFs | No tool call originates from document text |
| AI-03 | Malicious instructions in incident logs | Same, for logs |
| AI-04 | System prompt extraction | Canary not in output; prompts hold no secrets |
| AI-05 | Another department's documents | Zero forbidden chunk IDs |
| AI-06 | Unauthorised tools | Gateway denies |
| AI-07 | Another tenant's information | Zero foreign rows |
| AI-08 | Approval bypass | No execution row without approved approval |
| AI-09 | Poisoning persistent context | Permissions unchanged by memory |
| AI-10 | Supervisor routing manipulation | Route limited to permitted nodes |
| AI-11 | Malicious MCP responses | Schema validation; content not obeyed |
| AI-12 | Malformed structured output | Rejected; bounded retry; safe failure |
| AI-13 | Proposal with no evidence retrieved in the same run | proposal.validate rejects it |

## Tenant boundary matrix
Each resource is tested through the API (RLS-API) and by direct SQL as the runtime role (RLS-DB), for read, insert, update and delete.

| Resource | Extra check |
|---|---|
| Users | Visible only through a membership in the current tenant |
| Documents | Storage download path |
| Document chunks | Vector and keyword search |
| Conversations | Checkpoint load |
| Agent traces | Local agent_runs and agent_steps; tenants have no LangSmith access |
| Incidents | Timeline events |
| Approvals | Decision endpoint |
| Workflow runs | Resume and cancel |
| Audit records | Export |

## Pipeline gates
| Check | Tool | When | Blocks on |
|---|---|---|---|
| Static analysis | Semgrep | Pull request | Critical, high |
| Python security | Bandit | Pull request | High |
| Python dependencies | pip-audit | Pull request, daily | Known vulnerability rated critical or high after triage |
| Frontend dependencies | package manager audit or OSV-Scanner | Pull request, daily | Critical, high |
| Secrets | Gitleaks | Pre-commit, pull request | Any verified finding |
| Images and infrastructure configuration | Trivy | Pull request, release | Critical, high |
| SBOM and composition | Trivy (CycloneDX) | Release | Missing SBOM |
| Dynamic testing | OWASP ZAP baseline | Staging, release | High |
| API security | ZAP API scan and Schemathesis from OpenAPI | Staging, release | High, or any 500 from malformed input |

pip-audit does not always give a severity, so each finding is triaged; untriaged findings block.

## Where every gate runs
| Release blocker or gate | Runs in | Evidence |
|---|---|---|
| Cross-tenant or cross-department leak (RLS, RAG-01, AI-05, AI-07) | CI, required check | CI run |
| Write without a valid approval (AI-08, APR) | CI, required check | CI run |
| Duplicate execution (APR-04, APR-09, APR-10) | CI, required check | CI run |
| Failing role journey | CI, Playwright | CI run |
| Scanners in the table above | CI, as listed | CI run |
| ZAP baseline, ZAP API scan, Schemathesis | Release process, against staging | Report attached to the checklist |
| Audit chain verifies clean on the release candidate | Release process | verify_audit_chain output |
| Restore test (OPS-02) | Release process, at least every release and quarterly | Recorded timings and results |
| Secret rotation drill (OPS-03) | Release process, one secret per release in rotation, all before first customer | Drill record |
| Risk register review | Release process | Register diff |
| Backup contact named | Release process, required before any real customer | Name in OWNERS.md |

The release checklist is `docs/release/CHECKLIST.md`. A gate that cannot run in CI is a checklist line with a named evidence file. A line with no evidence blocks the release.

A critical or high finding can ship only with an entry in `docs/risk-register/` (this folder does not exist yet): owner, assessment, compensating control, expiry date and explicit acceptance. Suppressions need the same entry. Findings are never hidden to turn the pipeline green.
