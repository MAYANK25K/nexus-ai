# Security Decisions

Status: Phase 0 final review draft (revision 5). Every decision below is a plan; nothing is implemented yet.

"Decided" means the design is fixed and a test will prove it. "Open" means a named person must choose, and the date or phase by which they must.

| ID | Decision | State | Proven by | Revisit |
|---|---|---|---|---|
| D-01 | Checkpoints: gateway, own role and schema, forced row security on thread ID, strict serializer, off until proven. State holds IDs and codes only. If the spike fails, no PostgresSaver; state goes in `workflow_runs`. No accepted-risk path | Decided. **Spike passed** (Phase 1, Step 4): CKPT-01 to CKPT-08 pass against real PostgreSQL 16 and run in CI. PostgresSaver is used only behind the gateway; the `workflow_runs` fallback is not needed | CKPT-01 to CKPT-08 | Any LangGraph upgrade |
| D-02 | Audit: per-tenant HMAC chain, signed hourly anchors, nightly and pre-export verification, independent backups | Decided | AUD-01 to AUD-10 | Anchor interval after Phase 7 |
| D-03 | MFA by permission flag for approvers, administrators, managers, operators and auditors. Recovery codes and MFA reset cannot restore privileged access without new TOTP | Decided | MFA-01 to MFA-09, AUTH-03 | Reset delay (24 h proposed) in Phase 2 |
| D-04 | Emergency approval needs three distinct people. With fewer than three eligible people the path is switched off, not weakened | Decided | APR-13 | |
| D-05 | Login limit starts at 5 failures per 15 minutes per account and per address, with increasing delay | Decided as a start | AUTH-04 | Tuned in Phase 2 |
| D-06 | Evaluation results kept 180 days; hard delete on request | Decided | Dataset governance checks | |
| D-07 | Production LangSmith tracing off in V1. Tenant opt-in tiers are built in Phase 8 but not used for real customer data without a written policy. Staging uses synthetic data only | Decided | LS-01 to LS-03 | Before any tenant opt-in |
| D-08 | Self-hosted LangSmith is outside V1 | Decided | | Post-V1 |
| D-09 | No exactly-once promise. Unknown state is reconciled or decided by a person | Decided | APR-04, APR-09, APR-10 | |
| D-10 | No hosted model judge receives customer data in V1 | Decided | Evaluation gates | |
| D-11 | Argon2id parameters chosen by measurement on the target hardware and recorded here | Open: owner developer, Phase 2 | AUTH tests | |
| D-12 | One developer holds all incident and operations roles. A named backup contact is a release blocker before any real customer | Decided | Release checklist | |
| D-13 | Where independent backups and audit anchors live outside development (storage service and account) | Open: **needs your choice** before Phase 7. Development uses a second local volume, labelled not independent | OPS-07, AUD-07, AUD-08 | |
| D-14 | LangSmith region for the staging organisation | Open: **needs your choice** before the account is created. Only synthetic data goes there. No India region was listed in the earlier source, which is unverified | | |
| D-15 | Audit has two chains: a plain SHA-256 chain anyone can recompute and an HMAC chain. Signed anchors authenticate the heads. A standalone verifier needs an export and a separately obtained key trust list | Decided | AUD-11, AUD-14 | Phase 7 |
| D-16 | If anchoring fails for 6 hours (proposed), new high and critical executions pause. Audited command-line override for 1 hour | Decided as a start | AUD-12 | Tune after Phase 7 |
| D-17 | Signing-key compromise: revoke, key registry with validity periods, mark the window untrusted, re-anchor, compare with earlier backups. Events in the window may be unprovable, and the report says so | Decided | AUD-13 | Phase 7 |
| D-18 | Job queue: benchmark a PostgreSQL queue against Redis and Celery in Phase 1. Narrow claim role that sees no payloads. Correctness tests decide first; load target is 10 jobs per second, ten times a proposed V1 peak of 1. No transaction stays open while a job runs. Fewer moving parts wins if all criteria pass | **Outcome (Phase 1, Step 5): PostgreSQL queue chosen.** QUEUE-01 to QUEUE-04 pass against real PostgreSQL 16 and run in CI. Measured about 600 jobs per second on a development machine against the target of 10. Redis and Celery were not run side by side: the decision rule says the option that passes with fewer moving parts wins, and the PostgreSQL queue passes every criterion. Redis returns only if something else (such as rate limiting) needs it, and the need must be written down first | QUEUE-01 to 04, RLS-WORKER | Phase 1 |
| D-19 | Vertical slice in Phase 2b. Stub the intelligence, never the controls. The audit anchor writer is built in 2b | Decided | SLICE-01 to 03 | |
| D-20 | UI direction: Direction D (case file) is the leading candidate. Not locked: design work is on hold by the owner and the rendered result still needs a look | Open: owner | | When design resumes |
| D-21 | Checkpoint encryption is not a protection for primitive values or metadata, and the serializer is wrapped to refuse unencrypted data | Decided from the 6 Dec feasibility run | CKPT-08 | Any LangGraph upgrade |
| D-22 | orjson 3.13.0 has four advisories with no fixed release (PYSEC-2026-4403 to 4406: key hash collision and use-after-free in `loads`, two heap overflows in `dumps`). It is removed from the lock, not ignored: langsmith 0.16.12, langgraph-sdk 0.4.17 and langgraph-checkpoint-postgres 3.3.0 depend on `meteorjson`, Trail of Bits' drop-in fork with those fixes (PyPI provenance checked: published from trailofbits/meteorjson; LangChain made the switch in langgraph PR #10101). pip-audit runs with no exceptions | Decided and done. meteorjson 3.13.0 has two open advisories of its own (GHSA-qqhf-38q8-r27p, GHSA-qrww-563p-hxwh: dataclass namespaces kept alive, segfault when a custom `tzinfo.utcoffset` raises); not in OSV yet, low exposure here | pip-audit in CI; tests/test_supply_chain.py keeps orjson out of the lock | meteorjson maintenance ends 31 May 2027: move to whatever LangChain uses next before then; every meteorjson release |

## D-01 note: why not accept the risk
The earlier draft allowed an accepted risk if row security on the checkpoint tables could not be made to work. That is removed. The tables have no tenant column and the saver uses autocommit connections, so the design puts the isolation in the gateway, the role, the schema and the policy together, and each layer has its own test. If the proof fails, the fallback removes persistent checkpoints instead of tolerating a gap.
