# PROJECT_STATUS

Updated: 17 Dec 2026. Phase: **MVP demo release `v1.0.0-mvp`, not independently reviewed** (Phases 1, 2 and 2b done: v0.1.0, v0.2.0, v0.3.0; the MVP parts of Phases 3 to 8 are merged). The React portals came after the `v1.0.0-mvp` tag (PRs #44 and #45), and so did the last full read before the public release (PR #47).

A control is "implemented" only if this page links to the pull request whose CI run passed for it. Repo: https://github.com/MAYANK25K/nexus-ai

## What is implemented (Phase 1)
| Control | Tests | Evidence |
|---|---|---|
| Foundation: Postgres + pgvector in Docker (image pinned by digest), hash-locked Python dependencies | supply chain checks | https://github.com/MAYANK25K/nexus-ai/pull/1 |
| CI: tests, TRACE-01, bandit, semgrep, pip-audit, trivy, gitleaks, all actions pinned by SHA | CI workflow checks | https://github.com/MAYANK25K/nexus-ai/pull/2 |
| Roles and forced row-level security (nexus_owner, nexus_app, nexus_auth) | RLS-01 to RLS-10 | https://github.com/MAYANK25K/nexus-ai/pull/4 |
| Two companies in one database, shown step by step: `tools/two_companies.py` lets one company try to open, search, approve and change the data of the other (18 checks, also run in CI) | `test_two_companies_db.py` | https://github.com/MAYANK25K/nexus-ai/pull/49 |
| Checkpoint gateway: encrypted state, UUID/code-only state, separate role | CKPT-01 to CKPT-08 | https://github.com/MAYANK25K/nexus-ai/pull/5 |
| Job queue: SKIP LOCKED, leases, dead-letter, idempotency, column-level claim role | QUEUE-01 to QUEUE-04 | https://github.com/MAYANK25K/nexus-ai/pull/6 |
| LangSmith privacy: allowlist projection, buffered-op scrub, fail closed | LS-01 to LS-06 | https://github.com/MAYANK25K/nexus-ai/pull/7 |
| Encrypted backup, restore drill, alert channel, CODEOWNERS | OPS-01, 02, 04, 05, 06, 07 | https://github.com/MAYANK25K/nexus-ai/pull/8 |

## What is implemented (Phase 2)
| Control | Tests | Evidence |
|---|---|---|
| Users, tenants, memberships, Argon2id login with no account enumeration | AUTH-02 | https://github.com/MAYANK25K/nexus-ai/pull/10 |
| Sessions and one-time tokens stored as hashes, rotation, revocation, no self role change | AUTH-01, SESS-01, SESS-02, AUTHZ-02 | https://github.com/MAYANK25K/nexus-ai/pull/11 |
| TOTP MFA (secret encrypted outside the database), single-use codes and recovery codes, MFA by permission flag | MFA-01, 02, 03, 04, 09, AUTH-03; MFA-07 at service level | https://github.com/MAYANK25K/nexus-ai/pull/12 |
| HTTP API: login, MFA, password, role change and a tenant-scoped document read; __Host- cookie, CSRF token plus Origin check, security headers, rate limit by account, IP and user, every route against every role | AUTH-04, AUTHZ-01, AUTHZ-03, RLS-API, WEB-01, WEB-03 | https://github.com/MAYANK25K/nexus-ai/pull/15 |
| Unpatched orjson removed from the lock (LangChain moved to meteorjson), decision D-22 | pip-audit, supply chain checks | https://github.com/MAYANK25K/nexus-ai/pull/13 |
| Tamper-evident audit chain per tenant plus a platform chain (SHA-256 and HMAC links, insert-only, verifier with SEV1 alert) | AUD-01 to 06, 09, 10 | https://github.com/MAYANK25K/nexus-ai/pull/17 |
| Delayed MFA reset (24 h, cancellable, notified), platform reset for a sole Org Admin with two confirmations, fresh password and MFA within 5 minutes for sensitive admin actions | MFA-05, MFA-08, AUTHZ-02 | https://github.com/MAYANK25K/nexus-ai/pull/18 |

## What is implemented (Phase 2b, wave 1, and Phase 3 groundwork)
| Control | Tests | Evidence |
|---|---|---|
| Audit anchor writer: chain heads written outside the database; a failed write is audited, alerted, retried and marks the hour unanchored; after 6 hours high and critical executions pause until a success | AUD-12 | https://github.com/MAYANK25K/nexus-ai/pull/23 |
| Approvals core: hash bound to tenant, id, expiry and action; expiry; one decision wins; single use; no self-approval; role per environment; cross-tenant NOT_FOUND with audit; changed arguments need a new approval; fresh TOTP for high and critical | APR-01, 02, 03, 05, 06, 07, 08, 11, 12, MFA-06 | https://github.com/MAYANK25K/nexus-ai/pull/25 |
| Tool gateway: strict argument and output models, agent allowlist plus user permission, every call and denial audited, action tools only propose; simulated MCP server (labelled) | TOOL-01, TOOL-03 | https://github.com/MAYANK25K/nexus-ai/pull/22 |
| Safe upload intake (type by content, size, archive bomb and path tricks) and parsing in a subprocess with timeout; failures stay quarantined | FILE-01, FILE-02 | https://github.com/MAYANK25K/nexus-ai/pull/20 |
| Execution: one execution per approval, queued in the same transaction as the approval is used; the worker rechecks the tenant and the approval, pauses high-risk work while anchors fail, never retries an unknown result, and a reconciler settles unknown results | APR-04, APR-09, APR-10, RLS-WORKER | https://github.com/MAYANK25K/nexus-ai/pull/28 |
| Knowledge retrieval: departments, approved document versions only, hybrid search with citations, department isolation in row security, in the search query and in Python; downloads recheck permission and department; one seeded runbook | RAG-01, RAG-02, RAG-03 | https://github.com/MAYANK25K/nexus-ai/pull/29 |
| Scheduler: one process (or a thread of the dev API) runs the execution worker, the reconciler, due MFA resets, approval expiry and the hourly anchor; one failing job never stops the others | Scheduler tests; supports APR-02, AUD-12, MFA-05 | https://github.com/MAYANK25K/nexus-ai/pull/31 |
| End-to-end slice: an employee reports, a fake model routes, the investigation agent checks the service and cites the runbook, an operator requests the restart, a manager approves with fresh MFA, the worker restarts and verifies, every step is audited; incident text cannot change tools, target or risk | SLICE-01, SLICE-02, SLICE-03 | https://github.com/MAYANK25K/nexus-ai/pull/32 |
| Demo process: `python -m nexus_api.web` runs the scheduler in the same process, so an approved restart reaches VERIFIED by itself | Slice demo test | https://github.com/MAYANK25K/nexus-ai/pull/33 |
| Tool limits and run budgets: per-tool timeout, rate limit per tenant and tool, circuit breaker; iteration, tool-call and token budgets stop a run before it proposes anything; all audited; clear HTTP codes (429, 503, 504, 502, 422) | TOOL-02, TOOL-04 | https://github.com/MAYANK25K/nexus-ai/pull/35 |
| Knowledge over the API: departments, documents, upload (size checked before reading the body, intake and parse), approval by a second person with fresh MFA, search with citations; searches audited without the query text; first retrieval baseline recorded | FILE-01, FILE-02, RAG-01 to 03 over HTTP | https://github.com/MAYANK25K/nexus-ai/pull/36 |
| Clear HTTP status for tool limit and budget errors | TOOL-02, TOOL-04 | https://github.com/MAYANK25K/nexus-ai/pull/37 |
| Signed audit anchors (Ed25519) and an auditor verifier that compares every chain with them, also on a restored backup | AUD-07, AUD-08 | https://github.com/MAYANK25K/nexus-ai/pull/38 |
| Plain HTML screens without JavaScript: sign in and MFA, report an incident, investigate and request the restart, approve with a fresh TOTP code; all text escaped | WEB-02, plus the slice over HTTP | https://github.com/MAYANK25K/nexus-ai/pull/39 |
| Supervisor (router, investigation, remediation) with strict reply schemas, a fixed route table, untrusted text in marked blocks, evidence check and one budget per run; a rule-based fake model by default, Ollama by setting | AI-01, 03, 06, 10, 11, 12, 13, TOOL-04 | https://github.com/MAYANK25K/nexus-ai/pull/40 |
| Structured logs with no secrets or personal data; model errors answer 502 or 503; anchors must be signed outside local development; emergency approval confirmed off | LOG-01, APR-13 (switched off) | https://github.com/MAYANK25K/nexus-ai/pull/42 |
| MVP release: one-command demo setup and start, LangSmith tracing opt-in for the supervisor (tested against a fake endpoint), restore drill checks department documents, release checklist and SBOM | LS-01 to LS-03, OPS-02 | https://github.com/MAYANK25K/nexus-ai/pull/43 |
| Portals for the five roles (React, served by the same server), their read routes checked by role, audit record check on the server, strict browser rules (CSP with trusted types), idle screens stop polling; settings never print their secrets | AUTHZ-01, AUTHZ-03, WEB-03, AUD-07 | https://github.com/MAYANK25K/nexus-ai/pull/44 |
| One layout for all portals with a line that shows who has the problem now; on a phone nothing is opened (and recorded as read) before someone chooses it | WEB-02 (kept) | https://github.com/MAYANK25K/nexus-ai/pull/45 |
| Last full read before the public release: phone codes and passwords counted apart, requests over 64 KiB refused before they are read, an edited approval always refused, executions of a given-up job closed, no false alarm from the audit check, the parser gets no secrets, every migration applied, recovery codes usable on the website; MIT licence, beginner guide | AUTH-04, MFA-04, APR-01, APR-07, AUD-02, FILE-02, TOOL-02 (more cases) | https://github.com/MAYANK25K/nexus-ai/pull/47 |

## Not implemented yet (do not rely on these)
- Deferred by the MVP scope (docs/MVP_SCOPE.md): reranking, version conflict and staleness notes (Phase 3); ranked hypotheses, the full AI-01 to 13 set and an investigation baseline with a real model (Phase 4); the emergency approval path, which stays switched off, and the duplicate execution tabletop (Phase 5); keyboard audit and Playwright journeys (Phase 6); audit export (Phase 7); experiments, dashboards and regression gates (Phase 8); dynamic scans and an outside security review (Phase 9).
- The portals (D-38) have no: reject reason or "request changes", inviting a person, document screens, audit export, live updates (they ask again every few seconds), guide answers for employees (waits for knowledge quality) or failure-rate chart (nothing measures it). Browser journeys were run by hand in headless Chrome; Playwright in CI and a full keyboard and screen-reader audit are still to do.
- The default model is a rule-based fake, not AI; the operator names the service and environment. With Ollama there was one small test by hand (llama3.1:8b, see WHAT_WE_LEARNED.md, lesson 16); the automatic tests use a local stub. The service being restarted is a simulation.
- No cancel, no "request changes", no screen to resolve UNKNOWN; an unknown execution the reconciler cannot settle is only audited.
- Search uses an offline word-hash embedder; no real embedding model is chosen. Baseline (docs/release/retrieval_baseline_2026-12-15.json): recall@1 0.72 overall, 0.17 on paraphrases.
- Parsing runs inside the upload request (up to 20 s); no PDF parsing; the parser has a timeout but is not a real sandbox.
- A person can cancel a reset of their own phone code only through the API. The website offers this to admins.
- Notifications are recorded in `identity_events` but not sent; reset mail is discarded until a mail sender exists.
- Tool limits and the circuit breaker keep their state in process memory, per process.
- Anchors and backups are local folders (decision D-13 is open); audit key periods, revocation and the compromise drill (AUD-13) and the export verifier (AUD-11, AUD-14) are not built.
- Logs go to stderr only, with no shipping or retention.
- LangSmith tracing is opt-in and was tested against a fake endpoint only; the opt-in is per process, not per tenant (D-37).
- Open release-checklist lines (docs/release/CHECKLIST.md): secret rotation drill, dynamic scans, risk register review, backup contact, data-processing statement.
- Real alert delivery is untested until a GitHub token and SMTP settings are supplied.
- Required code-owner review is a repository setting, not yet turned on; with one developer it cannot be a second reviewer.
- Backup contact person is not named (see docs/OWNERS.md).
- Planned tests that no test is named after yet: WEB-04, NET-01, OPS-03, AUD-11, AUD-13, LIM-01, LIM-02, LEAK-01, AI-02, AI-04, AI-05, AI-07, AI-08, AI-09 (the CI-* entries are CI jobs, not test files). AUD-14 is covered only for the trust list. Some of these may be covered under another test id; none has been proven under its own.

## Known weaknesses
- The rate limit is a fixed 5 failures per 15 minutes with no increasing delay and no check against lists of leaked passwords, and a burst of parallel requests can get a few attempts past it. The client IP is the TCP peer; proxy headers are not trusted yet (Phase 9).
- A user who never enrolled TOTP can enroll it with only a password session; for a newly promoted user a stolen password is then enough. Decide a stronger enrollment rule before real users.
- meteorjson 3.13.0 (via LangChain) has two open advisories of its own and maintenance ends 31 May 2027 (D-22).
- The permission catalog is Python code, not the `permissions` table described in SECURITY_ARCHITECTURE.md.
- Passwords use the Argon2id defaults of the argon2-cffi library. The cost was not measured on the target machine (D-11 is open).
- Backup encryption uses RSA-OAEP + AES-GCM (pycryptodome) instead of the `age` tool proposed in the docs.

## Open items
See PHASE0_REVIEW_CHECKLIST.md, sections C and E.

## Next
After the MVP, about one pull request each: knowledge quality, agents with a real model, emergency approval, audit export with independent storage, evaluation, then hardening and v1.0.0.

## Log
- 5 Dec 2026: Revision 3 written, with seven refinements.
- 5 Dec 2026: Revision 4. Vertical slice, dual audit chain, queue benchmark rule.
- 6 Dec 2026: Revision 5. Build plan written. Checkpoint feasibility run on PostgreSQL 16.
- 7 to 8 Dec 2026: Phase 1 built in eight steps (foundation, CI, roles and RLS, checkpoint gateway, job queue, LangSmith privacy, backups and alerts, this status page). Tagged v0.1.0.
- 8 to 15 Dec 2026: Phase 2 steps 2.1 to 2.3 (identity core, sessions, TOTP MFA) and the orjson dependency fix.
- 15 Dec 2026: Phase 2 step 2.4, the HTTP API.
- 15 Dec 2026: Phase 2 steps 2.5 (audit chain) and 2.6 (MFA reset, reauthentication). Phase 2 exit gate met; tagged v0.2.0.
- 16 Dec 2026: auditor verifier, plain screens and supervisor merged; structured logs and MVP polish.
- 16 Dec 2026: MVP release: one-command demo setup, opt-in LangSmith tracing, restore drill, release checklist.
- 16 Dec 2026: React portals for the five roles, after the design in design/portals (D-20, D-38).
- 16 Dec 2026: the portals redesigned after the owner's trial: one layout for all roles and a line that shows who has the problem now (D-20).
- 16 Dec 2026: complete guide (GUIDE.md), lessons (WHAT_WE_LEARNED.md) and a new README with screenshots.
- 16 Dec 2026: last read before the public release: settings example, CI pins and the documents checked against the code.
- 17 Dec 2026: five more review branches merged: sign-in, approvals and worker, audit and operations, AI steps and tools, knowledge.
- 17 Dec 2026: README, guide and lessons now say how the project was built with Claude Code.
