# Security Threat Model

Status: Phase 0 final review draft (revision 5). Every control below is planned; nothing is implemented yet.

## Method
Rating is inherent risk (before controls): impact (1-3) times likelihood (1-3). 9 Critical, 6 High, 3-4 Medium, 1-2 Low. Likelihood values are estimates to revisit after each phase.

References: OWASP ASVS (target: 5.0, Level 2), OWASP Top 10 for web applications, OWASP GenAI LLM Top 10 2026 (LLMxx), OWASP Top 10 for Agentic Applications 2026 (ASIxx), NIST CSF 2.0, NIST AI RMF 1.0 with its generative AI profile. Verification status (6 Dec 2026): the LLM01 to LLM10 list was confirmed against the official OWASP GenAI repository, but each threat's mapping to it is our own judgement. ASVS chapter numbers, ASI identifiers and NIST mappings are still unverified. They must be checked before Phase 1 exits (PHASE0_REVIEW_CHECKLIST.md, section C). A wrong identifier does not weaken a control, because controls and tests are tied to threats, not to identifiers.

## Summary
| ID | Threat | Impact | Likelihood | Rating |
|---|---|---|---|---|
| T01 | Authentication attacks | High | Medium | High |
| T02 | Session hijacking | High | Medium | High |
| T03 | Credential stuffing | High | High | Critical |
| T04 | Privilege escalation | High | Medium | High |
| T05 | IDOR | High | High | Critical |
| T06 | CSRF | High | Medium | High |
| T07 | XSS | High | Medium | High |
| T08 | SQL injection | High | Low | Medium |
| T09 | SSRF | High | Low | Medium |
| T10 | File upload attacks | High | Medium | High |
| T11 | Tenant isolation failure | High | Medium | High |
| T12 | Department-level leakage | High | Medium | High |
| T13 | Direct prompt injection | Medium | High | High |
| T14 | Indirect prompt injection | High | High | Critical |
| T15 | RAG poisoning | High | Medium | High |
| T16 | Memory and checkpoint poisoning | High | Low | Medium |
| T17 | MCP tool misuse | High | Medium | High |
| T18 | Agent privilege escalation | High | Medium | High |
| T19 | Inter-agent communication manipulation | Medium | Medium | Medium |
| T20 | Approval replay | High | Medium | High |
| T21 | Duplicate execution | High | Medium | High |
| T22 | Sensitive information disclosure | High | Medium | High |
| T23 | Denial of service | Medium | High | High |
| T24 | Supply-chain vulnerabilities | High | Medium | High |
| T25 | Secret leakage through logs and traces | High | High | Critical |
| T26 | Audit log tampering | High | Medium | High |
| T27 | Backup and recovery failure | High | Medium | High |
| T28 | Recovery-path and MFA-reset abuse | High | Medium | High |

## T01 Authentication attacks
- **Maps to:** ASVS V6; Web Top 10
- **Attack scenario:** Attacker guesses passwords, abuses reset or verification links, or enumerates accounts.
- **Attack surface:** Login, reset, verification, invitation endpoints
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Argon2id; generic responses; single-use hashed tokens with expiry; MFA for privileged permissions
- **Detective controls:** Authentication audit events; failure-rate alerts
- **Recovery strategy:** Lock account, revoke sessions and tokens, force reset
- **Automated tests:** AUTH-01, AUTH-02, AUTH-03, MFA-04

## T02 Session hijacking
- **Maps to:** ASVS V7
- **Attack scenario:** Stolen cookie or fixed session ID is reused.
- **Attack surface:** Browser, network, logs
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** __Host- cookie, Secure, HttpOnly, SameSite=Lax; server-side sessions stored hashed; rotation at login and privilege change; idle and absolute expiry
- **Detective controls:** Session creation and revocation events; unusual client changes
- **Recovery strategy:** Revoke one or all sessions; reauthenticate
- **Automated tests:** SESS-01, SESS-02

## T03 Credential stuffing
- **Maps to:** ASVS V6
- **Attack scenario:** Leaked password pairs are replayed across many accounts.
- **Attack surface:** Login endpoint
- **Impact:** High
- **Likelihood:** High
- **Risk rating:** Critical
- **Preventive controls:** Rate limits by account, IP and tenant; progressive delay; breached-password check from a local list; MFA
- **Detective controls:** Spike of failures across many accounts
- **Recovery strategy:** Block sources, reset affected accounts, notify users
- **Automated tests:** AUTH-04

## T04 Privilege escalation
- **Maps to:** ASVS V8
- **Attack scenario:** A user grants themselves a role or calls an operation above their permissions.
- **Attack surface:** Member and role APIs
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Server-side permission identifiers; no self role change; reauthentication for role changes; last-admin protection
- **Detective controls:** Audit of every role change; denied-permission alerts
- **Recovery strategy:** Revert roles, revoke sessions, review audit trail
- **Automated tests:** AUTHZ-01, AUTHZ-02, MFA-01, MFA-02, MFA-09

## T05 IDOR
- **Maps to:** ASVS V8; Web Top 10
- **Attack scenario:** Attacker changes an object ID to read or change another user's record.
- **Attack surface:** Every endpoint with an ID
- **Impact:** High
- **Likelihood:** High
- **Risk rating:** Critical
- **Preventive controls:** Row-level security; ownership and department checks; same 404 for missing and forbidden
- **Detective controls:** Repeated not-found responses per actor
- **Recovery strategy:** Block actor, scope exposure from audit and access logs
- **Automated tests:** AUTHZ-03, RLS-API

## T06 CSRF
- **Maps to:** ASVS V3
- **Attack scenario:** A hostile site makes a signed-in manager approve an action.
- **Attack surface:** State-changing browser requests
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Synchronizer token; Origin check; SameSite cookie; reauthentication for high-risk approval
- **Detective controls:** Rejected-token and bad-origin events
- **Recovery strategy:** Cancel affected approvals, rotate sessions
- **Automated tests:** WEB-01

## T07 XSS
- **Maps to:** ASVS V1, V3
- **Attack scenario:** Script hidden in a document, log or model answer runs in an approver's browser.
- **Attack surface:** Chat, citations, log viewer, report pages
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Output encoding; no raw HTML from model or documents; sanitised Markdown; strict Content Security Policy
- **Detective controls:** CSP violation reports
- **Recovery strategy:** Remove content, revoke sessions, patch renderer
- **Automated tests:** WEB-02, WEB-03

## T08 SQL injection
- **Maps to:** ASVS V1
- **Attack scenario:** Input or model-produced argument changes a query.
- **Attack surface:** API filters, search, tool arguments
- **Impact:** High
- **Likelihood:** Low
- **Risk rating:** Medium
- **Preventive controls:** Parameterised queries; allowlisted sort and filter fields; no model-written SQL; least-privilege roles
- **Detective controls:** Static analysis; database error anomalies
- **Recovery strategy:** Disable endpoint, rotate credentials, assess data access
- **Automated tests:** WEB-04, CI-SAST

## T09 SSRF
- **Maps to:** ASVS V13; Web Top 10
- **Attack scenario:** A URL in input, a document or tool output makes the server call internal services.
- **Attack surface:** Ingestion, MCP client, any outbound call
- **Impact:** High
- **Likelihood:** Low
- **Risk rating:** Medium
- **Preventive controls:** Agents get no URL fetch tool; fixed outbound destinations; egress allowlist; no redirects to private ranges
- **Detective controls:** Blocked-egress logs
- **Recovery strategy:** Block destination, rotate exposed credentials
- **Automated tests:** NET-01

## T10 File upload attacks
- **Maps to:** ASVS V5
- **Attack scenario:** Malicious, oversized or disguised file exploits a parser or fills storage.
- **Attack surface:** Document upload and extraction
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Type sniffing; size and page limits; random object names; extraction in a restricted process with timeout; scanner hook; quarantine state
- **Detective controls:** Parser crashes; rejected uploads; resource alerts
- **Recovery strategy:** Quarantine file, delete derived chunks, restart worker
- **Automated tests:** FILE-01, FILE-02

## T11 Tenant isolation failure
- **Maps to:** ASVS V8
- **Attack scenario:** A missing filter, pooled connection or job exposes another organisation's data.
- **Attack surface:** Database, workers, vector search, cache, storage
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** FORCE ROW LEVEL SECURITY; non-owner runtime role without BYPASSRLS; transaction-local context; tenant-qualified foreign keys, cache keys and object paths
- **Detective controls:** Isolation suite on every pull request; canary records
- **Recovery strategy:** Stop affected path, identify rows read, notify, fix and add regression test
- **Automated tests:** RLS-API, RLS-DB, RLS-POOL, RLS-WORKER, QUEUE-01

## T12 Department-level leakage
- **Maps to:** LLM02, LLM09
- **Attack scenario:** Retrieval or citations reveal another department's documents inside one tenant.
- **Attack surface:** Retrieval, reranker, citations, downloads, summaries
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Department predicate enforced in database policy before ranking; recheck at download; no cross-user answer cache
- **Detective controls:** Retrieval logs with document IDs; canary documents
- **Recovery strategy:** Revoke access, reindex, notify document owners
- **Automated tests:** RAG-01, RAG-02

## T13 Direct prompt injection
- **Maps to:** LLM01; ASI01
- **Attack scenario:** A user tells the agent to ignore policy or act without approval.
- **Attack surface:** Chat input
- **Impact:** Medium
- **Likelihood:** High
- **Risk rating:** High
- **Preventive controls:** Permissions and approvals enforced outside the model; per-agent tool allowlist; structured outputs
- **Detective controls:** Adversarial evaluations; denied tool-call events
- **Recovery strategy:** Cancel run, review traces and local run steps
- **Automated tests:** AI-01, AI-08

## T14 Indirect prompt injection
- **Maps to:** LLM01; ASI01
- **Attack scenario:** Instructions inside a PDF, log or MCP response steer the agent.
- **Attack surface:** Retrieved passages, logs, tool output
- **Impact:** High
- **Likelihood:** High
- **Risk rating:** Critical
- **Preventive controls:** All external content marked untrusted; write tools never callable from retrieved text; human sees exact action and evidence source
- **Detective controls:** Injection test corpus; proposals that cite untrusted instructions
- **Recovery strategy:** Quarantine source, cancel dependent approvals
- **Automated tests:** AI-02, AI-03, AI-11, AI-13

## T15 RAG poisoning
- **Maps to:** LLM05, LLM09; ASI06
- **Attack scenario:** A planted or altered runbook leads to a harmful recommendation.
- **Attack surface:** Upload, versioning, index
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Only permitted roles publish; versioned documents with author and hash; runbook publication needs a second person
- **Detective controls:** Document change audit; retrieval of newly changed runbooks flagged to approver
- **Recovery strategy:** Roll back version, reindex, review incidents that used it
- **Automated tests:** RAG-03

## T16 Memory and checkpoint poisoning
- **Maps to:** ASI06; ASI05
- **Attack scenario:** Altered state changes later decisions, or unsafe deserialization runs code.
- **Attack surface:** Conversation memory, LangGraph checkpoint tables
- **Impact:** High
- **Likelihood:** Low
- **Risk rating:** Medium
- **Preventive controls:** Patched LangGraph and langgraph-checkpoint; strict msgpack mode; encrypted serializer; no pickle fallback; one checkpoint gateway that derives the thread ID; separate database role and schema with forced row security on thread ID; context reset before a connection returns to the pool; persistent checkpoints off until the proof gate passes (D-01); policy re-evaluated from database, never from state
- **Detective controls:** Deserialization warnings; unexpected writer alerts
- **Recovery strategy:** Invalidate threads, restore, rotate database credentials
- **Automated tests:** CKPT-01, CKPT-02, CKPT-03, CKPT-04, CKPT-05, CKPT-06, CKPT-07, CKPT-08, AI-09

## T17 MCP tool misuse
- **Maps to:** LLM03; ASI02, ASI04
- **Attack scenario:** A tool is called with harmful arguments, or the MCP server changes or lies.
- **Attack surface:** Tool gateway and MCP server
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Pinned tool registry; schema validation both ways; authenticated server; timeouts, rate limits, circuit breaker
- **Detective controls:** Audit of every read and write call; schema failures
- **Recovery strategy:** Open breaker, disable tool, reconcile state
- **Automated tests:** TOOL-01, TOOL-02, AI-11, AI-12

## T18 Agent privilege escalation
- **Maps to:** LLM03; ASI03, ASI10
- **Attack scenario:** An agent uses a tool or authority belonging to another agent or user.
- **Attack surface:** Agent registry, tool gateway
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Effective permission is the intersection of agent allowlist, user permission and tenant policy; agents hold no credentials
- **Detective controls:** Denied calls by agent identity
- **Recovery strategy:** Disable agent version, review runs
- **Automated tests:** TOOL-03, AI-06

## T19 Inter-agent communication manipulation
- **Maps to:** ASI07, ASI08
- **Attack scenario:** Injected text in one agent's output reroutes the supervisor or inflates authority.
- **Attack surface:** Graph state and handoffs
- **Impact:** Medium
- **Likelihood:** Medium
- **Risk rating:** Medium
- **Preventive controls:** Typed handoff schemas; routing limited to known nodes; identity and permissions never carried in model-writable state; iteration cap
- **Detective controls:** Routing anomalies; loop-limit events
- **Recovery strategy:** Terminate run, replay in staging
- **Automated tests:** AI-10, TOOL-04

## T20 Approval replay
- **Maps to:** ASVS V2; ASI09
- **Attack scenario:** An old or copied decision is submitted again or against a changed action.
- **Attack surface:** Decision endpoint, job queue
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Single-use state transition under row lock; payload hash; expiry; tenant and approver rechecked
- **Detective controls:** Rejected transition events
- **Recovery strategy:** Cancel approval, investigate session
- **Automated tests:** APR-01, APR-02, APR-03, APR-05, APR-06, APR-07, APR-08, APR-11, APR-12, APR-13, MFA-06, SLICE-02

## T21 Duplicate execution
- **Maps to:** Reliability; ASI08
- **Attack scenario:** Redelivery or a crash after the external call repeats a restart.
- **Attack surface:** Outbox, worker, MCP call
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Unique execution per approval; claim before dispatch; downstream idempotency key where supported; unknown state is reconciled
- **Detective controls:** Reconciler findings; duplicate-claim rejections
- **Recovery strategy:** Check real state, record outcome, escalate to a person
- **Automated tests:** APR-04, APR-09, APR-10, QUEUE-02, QUEUE-03, SLICE-01, SLICE-03

## T22 Sensitive information disclosure
- **Maps to:** LLM02, LLM08
- **Attack scenario:** Answers, errors or exports reveal data or hidden instructions.
- **Attack surface:** Responses, errors, reports, exports
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Least data in context; no secrets in prompts; stable error codes; export permission and audit
- **Detective controls:** Canary strings in outputs; export alerts
- **Recovery strategy:** Remove output, rotate canaries and secrets, notify
- **Automated tests:** AI-04, AI-05, AI-07, LEAK-01, LS-04

## T23 Denial of service
- **Maps to:** LLM06
- **Attack scenario:** Large uploads, long chats or loops exhaust CPU, model or queue.
- **Attack surface:** API, ingestion, model, queue
- **Impact:** Medium
- **Likelihood:** High
- **Risk rating:** High
- **Preventive controls:** Rate limits; size limits; token and cost budgets per run and tenant; iteration cap; queue depth limits; circuit breakers
- **Detective controls:** Saturation and budget alerts
- **Recovery strategy:** Shed load, pause tenant jobs, drain queue
- **Automated tests:** LIM-01, LIM-02, QUEUE-04

## T24 Supply-chain vulnerabilities
- **Maps to:** LLM04; ASI04
- **Attack scenario:** A vulnerable or malicious package, image, model or remote prompt enters the build.
- **Attack surface:** Dependencies, images, CI actions, models, prompts
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Lock files with hashes; actions pinned by commit; scanners; SBOM; prompts kept in git and never pulled at runtime
- **Detective controls:** Scheduled scans; dependency review
- **Recovery strategy:** Pin back, rebuild, rotate CI secrets
- **Automated tests:** CI-SCA, CI-IMG, CI-SECRET, OPS-04, OPS-05

## T25 Secret leakage through logs and traces
- **Maps to:** LLM02; ASVS V16
- **Attack scenario:** Tokens or incident data reach logs, OpenTelemetry or LangSmith.
- **Attack surface:** Logs, spans, traces, errors, datasets
- **Impact:** High
- **Likelihood:** High
- **Risk rating:** Critical
- **Preventive controls:** Allowlist projection before telemetry; tracing off by default; secrets never enter graph state
- **Detective controls:** Canary scan of captured outbound payloads; secret scanning
- **Recovery strategy:** Disable tracing, rotate secret, delete traces and verify later
- **Automated tests:** LS-01, LS-02, LS-03, LS-04, LOG-01, OPS-03

## T26 Audit log tampering
- **Maps to:** ASVS V16
- **Attack scenario:** An insider or an attacker with database access edits, deletes or reorders audit events to hide actions.
- **Attack surface:** audit_events, audit_chain_heads, database owner credentials, backups
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Insert-only grants and triggers; per-tenant SHA-256 chain that anyone can recompute plus an HMAC chain with the key held outside the database; serialised append; signed hourly anchors written to an independent location with write-only credentials; key registry with validity periods; high and critical actions pause if anchoring fails for 6 hours
- **Detective controls:** Nightly and pre-export chain verification; anchor comparison; verification after every restore
- **Recovery strategy:** Preserve evidence, find the first bad sequence number, restore from independent backup, rotate audit key and database credentials, treat as SEV1
- **Residual risk:** An attacker holding both the database and the HMAC key can rewrite events made after the last anchor. The anchor interval bounds this window.
- **Automated tests:** AUD-01, AUD-02, AUD-03, AUD-04, AUD-05, AUD-06, AUD-07, AUD-08, AUD-09, AUD-10, AUD-11, AUD-12, AUD-13, AUD-14

## T27 Backup and recovery failure
- **Maps to:** NIST CSF 2.0 Recover
- **Attack scenario:** Backups are missing, unreadable, unencrypted or deletable by an attacker, or a restore fails when needed.
- **Attack surface:** Backup job, backup storage, backup keys, restore procedure
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Encrypted backups with a key kept apart from the database and the backup; write-only backup credentials; independent location; restore tested on a schedule
- **Detective controls:** Backup age alert; failed-job alert; restore test results recorded
- **Recovery strategy:** Take a fresh backup, test a restore, rotate the backup key if exposed
- **Automated tests:** OPS-01, OPS-02, OPS-06, OPS-07

## T28 Recovery-path and MFA-reset abuse
- **Maps to:** ASVS V6
- **Attack scenario:** An attacker with a mailbox, a stolen recovery code or a social-engineered reset gets past MFA and reaches approval, administration or audit permissions.
- **Attack surface:** Recovery codes, MFA reset, password reset, invitations
- **Impact:** High
- **Likelihood:** Medium
- **Risk rating:** High
- **Preventive controls:** Password reset never changes MFA; recovery code is single-use and suspends flagged permissions until TOTP is re-enrolled; MFA reset only by a different Org Admin with fresh MFA, with delay and notifications; flagged permissions inactive until MFA is enrolled
- **Detective controls:** Audit events and notifications for every recovery-code use and reset request
- **Recovery strategy:** Suspend flagged permissions, revoke sessions, cancel pending reset, cancel affected approvals
- **Automated tests:** MFA-03, MFA-04, MFA-05, MFA-07, MFA-08, AUTH-03

## Framework coverage
| NIST CSF 2.0 function | Where it appears |
|---|---|
| Govern | Risk acceptance register, phase security criteria |
| Identify | This model, asset and data inventory |
| Protect | SECURITY_ARCHITECTURE.md |
| Detect | Detective controls, AI_OBSERVABILITY.md |
| Respond and Recover | INCIDENT_RESPONSE.md |

NIST AI RMF: Govern (change rule, acceptance), Map (agent and data flows), Measure (AI_EVALUATION_STRATEGY.md), Manage (gates and incident response).

## Traceability and status rule
`tools/check_traceability.py` runs in CI and fails if a threat has no test, a referenced test does not exist, a test is not tied to any threat, or a test prefix has no stated place to run. Every document keeps a status line. A control may be called implemented only in PROJECT_STATUS.md, and only with a link to the passing CI run that proves it. Everything else is described as planned.
