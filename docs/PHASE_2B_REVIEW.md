# Phase 2b Review

Status: Done 15 Dec 2026. Phase 2b exit gate met (SLICE-01 to 03 and the 2b tests pass in CI); gaps below are tracked in PROJECT_STATUS.md.

## Exit gate
Every test the build plan starts in 2b passes in CI: SLICE-01 to 03, APR-01, 02, 04 to 08, 10, 11, MFA-06, TOOL-01, 03, AUD-12, RLS-WORKER.

| Part of the slice | Evidence |
|---|---|
| Tool gateway and simulated MCP server | PR #22 |
| Approvals core | PR #25 |
| Audit anchor writer | PR #23 |
| Execution worker and reconciler | PR #28 |
| Knowledge retrieval with department isolation (Phase 3 work pulled forward) | PR #29 |
| Scheduler for the periodic jobs | PR #31 |
| End-to-end slice: report, route, investigate, approve, restart, verify, audit | PR #32 |
| Demo process runs the restart to VERIFIED by itself | PR #33 |

## Threats reviewed against what was built

### T17 MCP tool misuse
- Built: pinned in-code tool registry; strict argument and output models (TOOL-01); every call, denial and rejection audited; action tools only propose, never execute.
- Built after the review: timeouts, rate limits and circuit breaker (TOOL-02, PR #35).
- Open: server authentication is not applicable to the in-process simulation; AI-11 and AI-12 (Phase 4).

### T18 Agent privilege escalation
- Built: effective permission is the agent allowlist AND the user's permission, with tenant row security underneath (TOOL-03); agents hold no credentials (the gateway acts on the caller's validated session); denied calls are audited by agent name. The slice proves incident text cannot change the agent, tool, target or risk.
- Open: AI-06 (Phase 4, with real agents).

### T20 Approval replay
- Built: hash over tenant, approval id, expiry and action (APR-01); expiry (APR-02); one decision wins under row lock, guarded update and trigger (APR-03); single use (APR-05); no self-approval, also after promotion (APR-06, SLICE-02); role per environment (APR-07); cross-tenant answers NOT_FOUND and is audited (APR-08); changed arguments need a new approval (APR-11); cancel only while pending (APR-12); fresh TOTP for high and critical (MFA-06).
- Open: APR-13, the emergency path, stays switched off (Phase 5).

### T21 Duplicate execution
- Built: one execution per approval (unique key), queued in the same transaction as the approval is used; claim before dispatch (APR-04); an unknown result is never retried (APR-10, SLICE-03); a crash after the action becomes UNKNOWN and the reconciler settles it from the real state (APR-09).
- Open: a downstream idempotency key is not applicable to the simulation; an UNKNOWN the reconciler cannot settle is audited but not escalated to a person (Phase 5).

### T26 Audit log tampering
- Built: insert-only grants and triggers; per-tenant SHA-256 chain plus HMAC chain with the key outside the database; serialised append; verifier with SEV1 alert (AUD-01 to 06, 09, 10); hourly anchors outside the database, with failure audited, alerted and pausing high and critical execution after 6 hours (AUD-12).
- Open: anchors are local and unsigned and are not yet compared with the database (AUD-07, D-13, Phase 7); AUD-08, 11, 13, 14 (Phase 7).

## What changed after this review
- Anchors are now signed with Ed25519 and an auditor can compare every chain with them, also on a restored backup (PR #38, AUD-07 and AUD-08). What stays open is the independent storage place (D-13): the anchor folder is still on the same computer.
- The real supervisor with strict reply formats, one run budget and an evidence check replaced the fixed fake model (PR #40, AI-01, 03, 06, 10 to 13). AI-11 and AI-12 are covered there; the rest of the AI tests are still open.
- Also added later: tool limits and run budgets (PR #35), the knowledge API (PR #36), the plain screens (PR #39), structured logs (PR #42) and the React portals (PRs #44 and #45). PROJECT_STATUS.md has the list with links.

## What the review changed
- Found during merging: setup failed on a database made before Phase 3 because pgvector already lived in schema public. Fixed in PR #29 with a test.
- Found during review: the demo stopped at EXECUTING because the worker could not reach the in-memory simulated service. Fixed in PR #33 with an end-to-end test.
