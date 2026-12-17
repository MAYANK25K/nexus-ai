# Build Plan

Status: design document from Phase 0 (revision 5). What is built today, with proof, is in PROJECT_STATUS.md.

## The benchmark workflow
Employee reports an incident, agents investigate, a recommendation cites its evidence, a person approves, the worker runs a simulated action, the result is verified, and the audit log records it. Every phase either builds this path or makes it better. V1 scope is unchanged.

## Order
There is no deadline. A phase ends when its exit gate passes. Threat and test IDs refer to SECURITY_THREAT_MODEL.md and SECURITY_TEST_PLAN.md.

| Phase | Builds | Why now | Threats reviewed | Exit gate |
|---|---|---|---|---|
| 0 Specification | These documents | Decisions are cheapest to change here | All | The owner signs PHASE0_REVIEW_CHECKLIST.md, section D |
| 1 Foundation and spikes | Repository, lock files, CI, scanners, empty services, three spikes, backup and alert channel | Gates must exist before code they judge | T16, T24, T25, T27 | CI, CKPT-01 to 08, QUEUE-01 to 04, OPS-01, 04 to 07, TRACE-01 pass; OPS-02 run recorded; D-01 and D-18 outcomes written |
| 2 Identity and tenancy | Tables with row security, accounts, sessions, MFA, permissions, audit chain | Nothing else is safe without it | T01 to T06, T11, T26, T28 | AUTH, SESS, AUTHZ, MFA, RLS-API, RLS-DB, RLS-POOL, AUD-01 to 06, 09, 10, WEB-01 pass |
| 2b Vertical slice | The whole benchmark workflow, thin | Finds integration faults early | T17, T18, T20, T21, T26 | SLICE-01 to 03 and the 2b tests below |
| 3 Knowledge | Upload, parsing, hybrid search, reranking, citations, versions, conflict and staleness notes | Evidence quality limits everything after it | T10, T12, T14, T15 | FILE, RAG pass; retrieval baseline recorded |
| 4 Agents and tools | Real supervisor and agents, ranked hypotheses, full tool gateway | Replaces the stubs behind controls already proven | T13, T14, T17 to T19, T23 | TOOL-02, 04, AI-01 to 07, 09 to 13, LIM pass; investigation baseline recorded |
| 5 Approvals and execution | Expiry, cancellation, request changes, emergency path, reconciler | Failure cases of the slice | T20, T21 | All APR tests, AI-08; duplicate execution tabletop |
| 6 Core screens | Employee, IT Operator and Manager screens (design starts when the owner reopens it) | Screens follow proven behaviour | T07, T22 | Role journeys in Playwright; WEB-02, 03; keyboard check |
| 7 Admin and audit | Org Admin and Auditor screens, export, standalone verifier | Needs real events to show | T04, T26, T28 | AUD-07, 08, 11, 13, 14; D-13 chosen; audit tampering tabletop |
| 8 Evaluation and observability | LangSmith module, experiments, dashboards, alerts | Measures a system that exists | T22, T25 | LS-01 to 04, LOG-01; baselines and regression gate; traces tabletop |
| 9 Hardening and release | Dynamic scans, restore test, outside security review | Someone who did not build it looks | All | Every line of docs/release/CHECKLIST.md has evidence |

Phase 9 needs a reviewer who did not build it. If none is available, the release is labelled "not independently reviewed".

## Every phase ends the same way
1. Review the listed threats against what was built.
2. Add the security tests and keep all earlier ones green.
3. Update the documents and PROJECT_STATUS.md with links to passing runs.

## Phase 1, step by step
Each step is explained and agreed before any file changes.

| Step | What | Why |
|---|---|---|
| 1 | Repository layout, Python and JavaScript lock files with hashes, Docker Compose | The same versions on every machine |
| 2 | CI with tests, scanners and TRACE-01 | From here on nothing merges unchecked |
| 3 | PostgreSQL with the database roles and one tenant table under forced row security | Learn and prove the isolation pattern on one table first |
| 4 | Checkpoint spike as real CI tests (CKPT-01 to 08) | Decides whether PostgresSaver is used (D-01) |
| 5 | Queue spike: PostgreSQL queue against Redis and Celery (QUEUE-01 to 04) | Decides D-18 before code depends on either |
| 6 | LangSmith spike against a fake endpoint, including streaming and errors | Shows what the pinned SDK really sends. No account needed |
| 7 | Encrypted backup, restore, alert channel, CODEOWNERS | Recovery is tested while the data is worthless |
| 8 | PROJECT_STATUS.md with evidence links; close open verification rows | Planned and implemented stay separate |

## The vertical slice: stub the intelligence, never the controls
| Part | In 2b | Deepened in |
|---|---|---|
| Login, MFA, permissions, row security | Real | |
| Routing and investigation | Fixed, deterministic fake model | 4 |
| Retrieval | One seeded, approved runbook section | 3 |
| Tool gateway | Real: allowlist, permission, argument schema, audit | 4 |
| Monitoring and restart | Simulated MCP server, labelled | 4 |
| Approval | Real: hash, expiry, no self-approval, fresh MFA | 5 |
| Execution | Real: outbox, one execution row, unknown state | 5 |
| Audit | Real: both chains and the anchor writer (development location) | 7 |
| Workflow state | `workflow_runs` table, no persistent checkpoints needed | 4 |
| Screens | Plain, accessible forms | 6 |

Tests that start in 2b: SLICE-01 to 03, APR-01, 02, 04 to 08, 10, 11, MFA-06, TOOL-01, 03, AUD-12, RLS-WORKER.

## How each role moves forward
| Role | In the slice (2b) | Added later | The server never allows |
|---|---|---|---|
| Employee | Reports an incident, sees its status | Cited answers (3), conversation (4), screens (6) | Investigating, approving, reading audit, other departments' documents |
| IT Operator | Runs the investigation, requests the restart, approves non-production work requested by others | Hypotheses and evidence (4), emergency first approval (5), incident screens (6) | Approving own request, approving normal production work |
| Manager | Approves or rejects the production restart | Request changes, expiry, emergency second approval (5), decision queue (6) | Approving own request, changing the approved action |
| Org Admin | Seeded by script | Users, departments, documents, agent settings, tracing policy (7) | Changing own role, resetting own MFA, approving incidents |
| Auditor | Reads raw events through the verification command | Audit explorer, export, standalone verifier (7) | Any change |

## How results are judged
- Security assertions: all must pass.
- Quality: a target is written first, the first measured baseline is recorded, and later runs may not fall below it. No number is claimed before it is measured.
- Investigation: hypotheses ranked by evidence, what is missing and what would disprove each. Both false conclusions and needless refusals are counted.

## Not in this plan
More agents, roles or integrations, a monitoring dashboard product, a workflow builder, Kubernetes, SSO, billing, multi-provider orchestration, further security documents without an implementation need.

## Still open
| Item | Needed by |
|---|---|
| D-13: independent backup and anchor storage | Phase 7 |
| D-14: LangSmith staging region | Before the account is created |
| D-20: UI direction | Decided; the five portals are built (PROJECT_STATUS.md) |
| Docker Desktop runs on your laptop; keep Ollama as default | Phase 1, step 1 |
| NEXUS AI is a widely used name | Before anything public |
