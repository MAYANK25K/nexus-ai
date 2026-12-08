# PROJECT_STATUS

Updated: 8 Dec 2026. Phase: **1 Foundation, complete (release v0.1.0).**

A control is "implemented" only if this page links to the pull request whose CI run passed for it. Repo: https://github.com/MAYANK25K/nexus-ai

## What is implemented (Phase 1)
| Control | Tests | Evidence |
|---|---|---|
| Foundation: Postgres + pgvector in Docker (image pinned by digest), hash-locked Python dependencies | supply chain checks | Step 1 (initial commits on main) |
| CI: tests, TRACE-01, bandit, semgrep, pip-audit, trivy, gitleaks, all actions pinned by SHA | CI workflow checks | https://github.com/MAYANK25K/nexus-ai/pull/2 |
| Roles and forced row-level security (nexus_owner, nexus_app, nexus_auth) | RLS-01 to RLS-10 | https://github.com/MAYANK25K/nexus-ai/pull/4 |
| Checkpoint gateway: encrypted state, UUID/code-only state, separate role | CKPT-01 to CKPT-08 | https://github.com/MAYANK25K/nexus-ai/pull/5 |
| Job queue: SKIP LOCKED, leases, dead-letter, idempotency, column-level claim role | QUEUE-01 to QUEUE-04 | https://github.com/MAYANK25K/nexus-ai/pull/6 |
| LangSmith privacy: allowlist projection, buffered-op scrub, fail closed | LS-01 to LS-06 | https://github.com/MAYANK25K/nexus-ai/pull/7 |
| Encrypted backup, restore drill, alert channel, CODEOWNERS | OPS-01, 02, 04, 05, 06, 07 | https://github.com/MAYANK25K/nexus-ai/pull/8 |

## Not implemented yet (do not rely on these)
- Identity, login, MFA, sessions (Phase 2). No user can sign in.
- Agents, knowledge base, approvals, frontend portals (Phases 3 to 8).
- Audit chain and independent verifier.
- Independent backup storage with object lock (decision D-13 is open). Dev backups are a local folder.
- Real alert delivery is untested until a GitHub token and SMTP settings are supplied.
- Required code-owner review is a repository setting, not yet turned on; with one developer it cannot be a second reviewer.
- Backup contact person is not named (release blocker for later phases, see docs/OWNERS.md).

## Known weaknesses
- The LangSmith test for the `serialized` field has no canary inside the serialized object, so it would not fail if that field leaked. To be strengthened in Phase 2.
- Backup encryption uses RSA-OAEP + AES-GCM (pycryptodome) instead of the `age` tool proposed in the docs.

## Open items
See PHASE0_REVIEW_CHECKLIST.md, sections C and E.

## Next
Phase 2: identity (organisations, users, roles, sessions, MFA).

## Log
- 5 Dec 2026: Revision 3 written from the seven requested refinements.
- 5 Dec 2026: Revision 4. Vertical slice, dual audit chain, queue benchmark rule.
- 6 Dec 2026: Revision 5. Build plan written. Checkpoint feasibility run on PostgreSQL 16.
- 7 to 8 Dec 2026: Phase 1 built in eight steps (foundation, CI, roles and RLS, checkpoint gateway, job queue, LangSmith privacy, backups and alerts, this status page). Tagged v0.1.0.
