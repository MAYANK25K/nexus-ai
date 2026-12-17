# NEXUS AI: instructions for Claude Code

Multi-tenant IT-operations platform with AI agents and human approvals. Owner: Mayank (GitHub MAYANK25K, repo MAYANK25K/nexus-ai). Windows, PowerShell, VS Code, `.venv`, Docker Desktop (Postgres 16 + pgvector in `infra/docker-compose.yml`), Ollama. Built backend-first, security-first, in small steps with real tests.

## How to work (the owner's rules)
- One branch per step (`feat/...`, `fix/...`, `docs/...`), commit, push, open a PR with `gh pr create` (English title and description), merge with a MERGE COMMIT (never squash), then `git checkout main; git pull; git log --oneline --graph -5`.
- PR titles and descriptions are in simple, plain English that anyone can follow: a plain one-line title, then "Why" (the problem), "What changed", "How we checked it" (tests and sabotage checks in plain words) and "Not done yet" (honest limits). Explain any technical term in a few words the first time.
- NEVER add `Co-Authored-By` or `Claude-Session` lines to commits, and no "Generated with" line in PR descriptions. The commits are the owner's alone.
- Explain briefly in Hinglish (Hindi in English letters) what you are doing and why, one or two lines per step. Commit messages, PR titles and descriptions, code comments and docs stay in English.
- Keep replies short. The owner is easily overwhelmed by volume. Say what changed, what to run, what to expect.
- Every control gets tests, and every important test is sabotage-checked (break the code on purpose, confirm the test fails, restore). Report honest limits.
- Run `python -m pytest -q` before every commit. Also `python -m bandit -q -r apps worker tools db ops -ll` and `python tools/check_traceability.py docs`.
- Dependencies: only exact pins in `requirements.in`, regenerate the lock with `uv pip compile requirements.in --universal --generate-hashes --python-version 3.11 -o requirements.lock`. Never paste lock files by hand. Actions in workflows stay pinned by commit SHA.
- Secrets live only in `.env` (gitignored). Never print or commit them.
- Docs in `docs/*.md` (top level, except PROJECT_STATUS.md and PHASE0_REVIEW_CHECKLIST.md) must have a `Status:` line on line 3 (TRACE-01).
- A control counts as "implemented" in `docs/PROJECT_STATUS.md` only with a link to the PR whose CI passed.

## Definition of done (every step, every agent)
A step is NOT done until all of these hold, in this order:
1. Real tests for every control, including the database tests run against a real database (`REQUIRE_DB=1`).
2. At least one sabotage check per important control: break it on purpose, see the test fail, restore. Report CAUGHT/MISSED; a MISSED check means a missing test, so add it.
3. `python -m pytest -q` (all pass; check the exit code, never only the last line through a pipe), `python -m bandit -q -r apps worker tools db ops -ll`, `python tools/check_traceability.py docs`.
4. Commit, push, PR, and CI green (`gh pr checks <n> --watch`).
5. PROJECT_STATUS.md updated with the PR link once merged; anything skipped goes under "Not implemented yet".

## Scope
Build only what `docs/MVP_SCOPE.md` marks as MVP; deferred items are listed, not built. Ask before building anything in neither column.

## Parallel work
Worktrees live outside the repo (`../nexus-ai-<slug>`, branch `feat/<slug>`), each with its own database or Postgres port and a reserved migration number. Agents open PRs but never merge; the coordinator merges one PR at a time in dependency order, after merging the new `main` into the branch and rerunning the full checks.

## Architecture in one screen
- Postgres roles: `nexus_admin` (bootstrap superuser, setup only), `nexus_owner` (NOLOGIN, owns tables), `nexus_app` (runtime, forced RLS via `current_setting('app.tenant_id', true)`), `nexus_checkpoint`, `nexus_job_claim` (column-level grants), `nexus_auth` (identity tables only; no tenant data, no checkpoints).
- `db/setup.py` creates roles and applies `db/migrations/00N_*.sql` as nexus_owner. It must stay idempotent and work on a FRESH database (CI starts empty).
- psycopg connections use autocommit so `conn.transaction()` is a real transaction.
- `apps/api/nexus_api/`: `checkpoint_gateway.py` (only importer of PostgresSaver), `secure_serde.py`, `job_queue.py` (SKIP LOCKED, leases, dead-letter), `observability/langsmith/` (privacy scrub), `identity/` (`passwords.py` Argon2id, `service.py` login, `sessions.py` sessions and one-time tokens).
- `ops/`: encrypted backups (RSA-OAEP + AES-GCM, public key only on host), restore drill, alert channel (GitHub issue label `security-alert` + email).
- CI (`.github/workflows/ci.yml`): tests, database job (real Postgres, `REQUIRE_DB=1`), bandit, semgrep, pip-audit, trivy, gitleaks.
- Specs and test IDs: `docs/BUILD_PLAN.md`, `docs/SECURITY_TEST_PLAN.md`, `docs/SECURITY_ARCHITECTURE.md`, `docs/SECURITY_THREAT_MODEL.md`, `docs/OPERATIONAL_SECURITY.md`.

## Status
- Phase 1 (foundation, CI, RLS, checkpoints, job queue, LangSmith privacy, backups and alerts) is DONE and tagged `v0.1.0`.
- Phase 2 (identity):
  - 2.1 users, tenants, memberships, Argon2id login: merged (PR #10).
  - 2.2 sessions, one-time tokens (AUTH-01, SESS-01, SESS-02, AUTHZ-02 service level): merged (PR #11).
  - 2.3 TOTP MFA and recovery codes (MFA-01 to 04, 09, AUTH-03): merged (PR #12). Dependency fix D-22 (orjson -> meteorjson): merged (PR #13).
  - 2.4 FastAPI app and endpoints (`apps/api/nexus_api/web/`), rate limit (AUTH-04), route matrix (AUTHZ-01, 03), CSRF and headers (WEB-01, 03): merged (PR #15). Run it with `python -m nexus_api.web`.
  - 2.5 audit chain (AUD-01 to 06, 09, 10): merged (PR #17).
  - 2.6 delayed MFA reset, sole-admin platform reset, fresh reauthentication (MFA-05, 08, AUTHZ-02): merged (PR #18). Phase 2 tagged `v0.2.0`.
- Phase 2b (vertical slice) is DONE and tagged `v0.3.0`: tool gateway (#22), approvals (#25), anchor writer (#23), execution worker (#28), knowledge retrieval (#29), scheduler (#31), end-to-end slice (#32), demo process (#33). Review: docs/PHASE_2B_REVIEW.md.
- MVP demo release `v1.0.0-mvp` (16 Dec 2026), not independently reviewed: Phases 3 to 8 MVP parts, PRs #35 to #43.
- Demo: `python tools/demo.py setup`, then `python tools/demo.py start` (README.md, docs/RUN_IT.md). Bandit is not in `.venv`; CI installs it from requirements-scan.lock.
- Last full read before the public release: PR #47 (plain comments, fixes with tests, README, docs/RUN_IT.md, MIT licence).
- React portals (D-38) in `apps/web`: `npm ci`, `npm test`, `npm run build` there; the API serves `dist` at `/app/`. CI job `web`.
- Parallel work: agents build in separate git worktrees, each with its own database (`POSTGRES_DB=nexus_wt_*`) and a reserved migration number; only the coordinator merges, one PR at a time.
- Known weaknesses to fix later: backups are a local folder (decision D-13 open); TOTP enrollment needs only a password session (decide a stronger rule before real users); meteorjson maintenance ends 31 May 2027 (D-22).

## Next task
After the MVP, about one PR per phase (owner prefers few PRs): knowledge quality, agents with a real model and evaluation, emergency approval, audit export with independent storage (D-13), then hardening and `v1.0.0`. Open release lines: docs/release/CHECKLIST.md.
