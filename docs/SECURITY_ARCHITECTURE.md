# Security Architecture

Status: design document from Phase 0 (revision 5). What is built today, with proof, is in PROJECT_STATUS.md.

## Principles
1. The model proposes. Code decides.
2. Deny by default; missing context returns nothing.
3. Documents, logs, tool output, MCP responses, queue messages and checkpoints are untrusted.
4. The audit log in PostgreSQL is authoritative. Telemetry is not.

## Trust boundaries
| Boundary | Crossing | Control |
|---|---|---|
| Browser to web and API | All input | Session, CSRF, validation, rate limit |
| API and worker to PostgreSQL | Every query | Runtime role and row-level security |
| API to worker through the job queue | Job messages | IDs only; worker reloads and reauthorises. The queue is a PostgreSQL table, not Redis (D-18) |
| Agents to tools | Every call | Tool gateway |
| Worker to MCP server | Requests and responses | Service authentication, schemas, timeouts |
| Application to model provider | Prompts | Data minimisation, provider policy |
| Application to LangSmith | Telemetry | Off by default, allowlist projection |

Outbound traffic is limited to the configured model provider, the MCP server, the mail service and, only when enabled, LangSmith.

## Database roles
| Role | Used by | Rights |
|---|---|---|
| nexus_owner | Migrations only | Owns schema; credentials absent from running services |
| nexus_app | API and worker | No ownership, no BYPASSRLS, not superuser |
| nexus_auth | Identity module | Only identity tables needed before a tenant is known |
| nexus_checkpoint | Checkpoint gateway only | Only the `checkpoints` schema; no access to business tables |
| nexus_audit_verify | Audit verification job (command line) | Read-only on audit tables and chain heads through its own policy; no BYPASSRLS, no writes |

`nexus_app` has no rights on the `checkpoints` schema, and `nexus_checkpoint` has none on business tables. Each is tested with direct SQL.

```sql
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON documents TO nexus_app
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- inside every transaction
SELECT set_config('app.tenant_id', $1, true);
```
- Department access is an additional restrictive policy on documents and chunks.
- Foreign keys include tenant_id, because referential integrity checks are not filtered by row security.
- Views must not run with owner rights that skip policies.
- Superusers bypass row security, so no service connects as one.
- audit_events grants INSERT and SELECT only to the runtime role. Tamper evidence is in the Audit integrity section.
- Workers set context from the database record of the job, then verify the actor's membership again.
- Vector search starts as exact search inside the filtered set. An approximate index is added only after recall under filtering is measured.

## LangGraph checkpoints (Decision D-01: decided, with a proof gate)
Facts checked in the pinned source (langgraph 1.2.25, langgraph-checkpoint 4.3.2, langgraph-checkpoint-postgres 3.2.1, re-checked on 3.3.0 for decision D-22): the saver creates four tables (`checkpoint_migrations`, `checkpoints`, `checkpoint_blobs`, `checkpoint_writes`); the three data tables have a `thread_id TEXT` column and no tenant column; `PostgresSaver.from_conn_string` opens its connection with `autocommit=True`; `LANGGRAPH_STRICT_MSGPACK` exists and defaults to false; `JsonPlusSerializer` defaults to `pickle_fallback=False`.

Because autocommit connections cannot hold transaction-local context, the design does not depend on it. Layers, all required:
1. **One door.** `CheckpointGateway` is the only module that imports the saver. It loads the conversation under row security, then builds the thread ID itself as `{tenant_id}:{conversation_id}`. Callers never supply a thread ID. A static test fails if any other module imports the saver.
2. **Own role and schema.** Tables live in schema `checkpoints`, owned by `nexus_owner`, accessed only as `nexus_checkpoint`. The tables are created by a migration, never by the running service.
3. **Row security on thread ID.** FORCE row security with a policy that allows a row only when the tenant context is set and the thread ID starts with that tenant followed by a colon. No context means no rows.
4. **Session-scoped context, always reset.** The gateway takes one connection per operation, sets the tenant context for the session, runs the saver, then clears it (`DISCARD ALL`) before the connection returns to the pool. A reused connection must carry nothing.
5. **Hardened serialization.** `LANGGRAPH_STRICT_MSGPACK=true`, `pickle_fallback` never enabled, no cache backend that falls back to pickle, and `langgraph-checkpoint` at 4.1.1 or later. The encrypted serializer is used with a key held outside the database, wrapped so that it **rejects any value without a cipher marker**: on its own it loads unencrypted data placed in the database. Encryption covers only part of the state. Strings, numbers and checkpoint metadata are stored as readable JSON, so state holds IDs and codes only. Strict mode blocks a disallowed constructor by returning its raw arguments instead of raising, so loaded state is validated against a typed schema (CKPT-02, CKPT-08).
6. **Policy never read from state.** State holds IDs and typed data. Permissions, tenant and approval status are reloaded from the database.

```sql
-- sketch for the spike; the real policy is written and tested in Phase 1
ALTER TABLE checkpoints.checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE checkpoints.checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY ckpt_tenant ON checkpoints.checkpoints TO nexus_checkpoint
  USING (nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
         AND starts_with(thread_id, current_setting('app.tenant_id', true) || ':'))
  WITH CHECK (nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
         AND starts_with(thread_id, current_setting('app.tenant_id', true) || ':'));
```
**Feasibility result (6 Dec 2026).** A throwaway script on PostgreSQL 16 with the candidate pins showed that thread-ID row security works with PostgresSaver, including reuse after `DISCARD ALL` and concurrent tenants. It also found the two serializer limits in layer 5. The scripts are in `evidence/d01/`. This is not the proof gate.

**Proof gate.** Persistent checkpoints are not switched on in any code path until CKPT-01 to CKPT-08 pass in CI against real PostgreSQL. Until then the code uses no saver or an in-memory one.

**Fallback, decided now so that no risk has to be accepted.** If the Phase 1 spike cannot make CKPT-01 to CKPT-08 pass, PostgresSaver is not used. Incident workflow state is stored in our own `workflow_runs` table under the normal tenant policy, and LangGraph runs in memory and resumes from that table. The incident order is fixed in code, so the state is small and typed. The cost is losing built-in checkpoint history, which V1 does not need.

The outcome is recorded in SECURITY_DECISIONS.md (D-01) before Phase 2 starts. There is no "accepted risk" path for checkpoints.

## Job queue (Decision D-18: rule decided, outcome after the Phase 1 benchmark)
The outbox already lives in PostgreSQL, so a PostgreSQL queue (`FOR UPDATE SKIP LOCKED`, leases, retry times, idempotency keys, a dead-letter state) may replace Redis and Celery in V1. Phase 1 benchmarks it against Redis and Celery on four criteria: it handles 10 jobs per second (ten times a proposed V1 peak of 1), never lets two workers claim one job, recovers abandoned jobs after lease expiry, and keeps tenant context intact. The option that passes with fewer moving parts wins. Redis stays only if something still needs it, such as rate limiting, and the need is written down.

A queue in the database has one new problem: a worker must see jobs before it knows their tenant, which conflicts with forced row security. So claiming uses a narrow role, `nexus_job_claim`, whose policy exposes only job ID, tenant ID, kind, status and lease, never the payload. The worker then sets the tenant context from the job's database record and reloads everything as the normal runtime role (RLS-WORKER). Tests: QUEUE-01 to QUEUE-04.

## Identity and sessions
- Passwords: Argon2id. Reset, verification, invitation and session tokens: 256-bit random, stored as hashes, with expiry. Single-use except sessions.
- Recovery codes hashed and single-use. TOTP secrets encrypted with a key held outside the database.
- Cookie: __Host- prefix, Secure, HttpOnly, SameSite=Lax. CSRF token plus Origin check.
- Sessions rotate after login, password, MFA, email or role change, and can be revoked individually or all at once.
- MFA is required by permission, not by role name. See MFA and privileged access below.
- Reauthentication within the last 5 minutes for role changes, MFA reset, invitation of administrators and tracing policy changes.
- Starting limit: 5 failures per 15 minutes per account and per address, with increasing delay. To be tuned. Built: the 5 per 15 minutes (also per user), without the increasing delay.
- Local mail catcher in development; an SMTP adapter in deployment. Not built: notifications are recorded but no mail is sent (PROJECT_STATUS.md).

## MFA and privileged access (Decision D-03)
Each row in `permissions` has a `requires_mfa` flag. It is true for every `approval.decide.*` permission, user, role, department and document management, agent settings, tracing policy, and `audit.read` and export. In practice this covers IT Operators, Managers, Org Admins and Auditors; Employees do not need it. A golden list in the tests stops a new permission from being added unflagged.
- A session carries `mfa_verified_at`. A flagged permission is denied with a stable code unless the session passed MFA. High and critical approvals need MFA within the last 5 minutes.
- Granting or inviting someone into a flagged role is allowed, but the flagged permissions stay inactive until that person has enrolled TOTP and saved recovery codes.
- **Password reset never changes MFA.** A reset revokes all sessions and nothing else.
- **A recovery code is single-use.** Using one revokes all other sessions, notifies the user and all Org Admins, writes an audit event, and suspends flagged permissions until a new TOTP is enrolled. So a stolen recovery code opens a session that cannot approve, administer or read the audit log.
- **MFA reset is never self-service and never by email alone.** Another Org Admin with fresh MFA performs it, after a recent reauthentication, with a 24-hour delay (proposed, tuned in Phase 2), notifications to the user and all Org Admins, and a cancel option for the user. Flagged permissions stay suspended until new TOTP is enrolled. Nobody can reset their own MFA, and the person who starts a reset cannot also be the person it is for.
- If an organisation has one Org Admin, MFA reset for that admin is a platform command-line procedure on the server, with every use audited and a written two-party confirmation (admin and platform owner). This is a stated limitation with that compensating control, not an exception to the rules above.
- TOTP secrets are encrypted with a key held outside the database. TOTP codes are single-use within their window.

## Audit integrity (Decision D-02)
`audit_events` stays insert-only for the application and gains tamper evidence. Planned columns: `tenant_id`, `seq` (per tenant, from 1, unique), `occurred_at`, `actor_id`, `action`, `target_type`, `target_id`, `correlation_id`, `payload` (IDs and codes only, no secrets or personal text), `payload_sha256`, `prev_hash`, `event_hash`, `prev_mac`, `mac`, `key_id`.
- **Two chains.** `event_hash = SHA-256(canonical fields || prev_hash)` can be recomputed by anyone, so an outside auditor can check order and completeness with no secret. `mac = HMAC-SHA256(audit_key, canonical fields || prev_mac)` can be recomputed only by us, and stops an attacker with database access alone from forging a consistent chain between anchors. The audit key stays in the secret store, carries a `key_id`, and retired keys are kept to verify old events. Platform-level events use their own chain. A plain hash chain does not say who wrote it; the signed anchors do.
- **Serialised append.** One function appends events. It locks the tenant's row in `audit_chain_heads` (last seq and mac) in the same transaction as the business change, so there are no forks or duplicate numbers.
- **Insert-only.** UPDATE, DELETE and TRUNCATE are denied by grants and by a trigger. The owner role could remove a trigger, so the chain and anchors, not the trigger, are the real defence against a privileged attacker.
- **Anchors.** Every hour (proposed) a job signs the head of each chain (tenant, seq, event_hash, mac, time, signing key id) with a separate signing key and writes it to an independent location with write-only credentials (see OPERATIONAL_SECURITY.md). An attacker who rewrites the database and holds the HMAC key can still only rewrite history after the last anchor.
- **Verification.** `verify_audit_chain` recomputes every chain, checks the heads table, and compares with the latest anchors. It runs nightly, before every audit export, after every restore, and on demand. It runs as `nexus_audit_verify`. Any failure is SEV1 and pages the owner.
- **Independent verification.** An export holds a contiguous range of events (never a filtered subset), the hash that precedes the range, and the anchors that cover it. `tools/verify_audit_export.py` needs the export and a **trust list of public-key fingerprints obtained separately from the export**. Keys carried inside an export are never trusted by themselves, because a forger could rewrite the log, sign it with a new key and include that key. The fingerprints are published outside the application when a key is created. The verifier recomputes the SHA-256 chain over a written canonical encoding (RFC 8785 JSON canonicalisation proposed), checks every anchor signature, reports missing, altered or reordered events, and states the last sequence number that is anchored. An auditor who can read the independent anchor location compares the latest anchor there, which also exposes a cut-off tail. The verifier uses no database and no secret. A period with no valid anchor is listed as "not independently anchored" and never accepted silently.
- **If an anchor cannot be written.** The failure is recorded as an audit event and raised as SEV2, and the job retries with increasing delay. If no anchor has succeeded for 6 hours (proposed), new high and critical approvals and executions pause until one does (fail closed). Reads and low-risk work continue. A platform-owner override exists on the command line, is audited, and expires after 1 hour.
- **If the signing key is compromised.** Revoke it and record the suspected start. The key registry keeps every public key with `valid_from`, `valid_to` and `revoked_at`, so old anchors still verify against the right key. Anchors signed inside the compromise window are marked untrusted, and the events they cover are checked against backup copies and anchors made before the window. A new key then signs fresh anchors over the full chain. A fresh anchor shows what the log said when it was signed; it cannot vouch for the compromise window. The new key's registration is an audit event kept in the offline copy of the registry. If an attacker held both the database and the signing key, events inside the window cannot be proven, and the report says so.
- **Erasure.** Audit payloads hold no personal data, so a person's erasure request is handled by pseudonymising the user row, and the chain stays intact.
- **Independent backups** of the audit tables and anchors are specified in OPERATIONAL_SECURITY.md.

## Evidence sources
Every citation opens the real source excerpt. Opening one rechecks the user's tenant and department permission (RAG-02), shows untrusted text as plain text (WEB-02), and is itself an audited read. A proposal must cite evidence that was retrieved in the same run, or `proposal.validate` rejects it (AI-13). Confidence is never shown as a percentage; the agent states what supports each hypothesis, what is missing, and what would disprove it.

## Tool gateway
Every call passes, in order: registered tool and version; agent allowlist; user permission; tenant policy; argument schema; rate limit and budget; risk classification; approval record for writes; circuit breaker; execution with timeout; output schema and size check; audit record. Reads are audited too.

Starting limits: 8 agent iterations, 15 tool calls per run, 10 s read timeout, 60 s action timeout, token and cost budgets per run and per tenant. All configurable. Built defaults (D-32): 10 iterations, 10 tool calls and 20000 tokens per run; a tool call gets 5 s and 30 calls per minute per tenant and tool. There is no cost budget per tenant yet.

No shell, free SQL, free file access or free HTTP tool exists.

## Approval and execution
- Decision, state change, audit event and outbox row are written in one transaction under a row lock.
- Approval binds tenant, tool, tool version, canonical arguments and expiry in a hash.
- Delivery from the outbox is at least once. The executor allows one execution row per approval and claims it before dispatch.
- Exactly-once effect is not promised. It is possible only where the downstream system honours our idempotency key.
- A crash or timeout after dispatch gives state unknown. The reconciler queries real state; if it cannot tell, a person decides.
- Emergency two-step approval needs three distinct people: requester, IT Operator, Manager.

## Operational security
Backup encryption, restore testing, secret rotation, dependency ownership and security alert handling are specified in OPERATIONAL_SECURITY.md. Each has tests (OPS-01 to OPS-07) and a place in the release checklist.
