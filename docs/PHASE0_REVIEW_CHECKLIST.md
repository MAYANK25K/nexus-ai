# Phase 0 Review Checklist

Date: 6 Dec 2026. This is the sign-off list from before any code was written, kept as a record. "Nothing below is implemented" was true that day; what is built now, with proof, is in PROJECT_STATUS.md. "Documented" means written and cross-checked for consistency, not built.

## A. Your seven refinements
| # | Request | Where it is answered | State |
|---|---|---|---|
| 1 | Checkpoint isolation decided, proven by tests before persistent checkpoints | SECURITY_ARCHITECTURE.md (checkpoints), SECURITY_DECISIONS.md D-01, tests CKPT-01 to 08. Accepted-risk path removed; fallback decided | Documented. Spike result still to come in Phase 1 |
| 2 | Tamper-evident audit, verification, independent backups | SECURITY_ARCHITECTURE.md (audit integrity), D-02, threat T26, tests AUD-01 to 10, OPERATIONAL_SECURITY.md | Documented. Storage location open (D-13) |
| 3 | MFA for approvers, administrators, auditors; recovery and reset cannot bypass | SECURITY_ARCHITECTURE.md (MFA and privileged access), D-03, threat T28, tests MFA-01 to 09 | Documented |
| 4 | Backup encryption, restore tests, rotation, dependency ownership, alert handling | OPERATIONAL_SECURITY.md, threat T27, tests OPS-01 to 07, INCIDENT_RESPONSE.md playbooks | Documented |
| 5 | Every threat maps to a test; every gate runs in CI or the release process; planned is never called implemented | Threat model (28 threats), test plan ("Where each test group runs", "Where every gate runs"), `docs/release/CHECKLIST.md`, `tools/check_traceability.py`, status rule | Check passes on the documents. It is not yet in CI |
| 6 | Verify technical claims, versions, standards | Section B and C below | **Partly done.** See what is not verified |
| 7 | Scope unchanged | No new agents, integrations, roles or screens. Added: 3 threats, 4 documents, 1 script, test IDs | Yes |

One plan-document note: the project plan says "25 threats" and "seven documents". Those become 28 threats and eleven documents; the plan text should be updated at sign-off.

## B. Verified on 5 Dec 2026 (PyPI release data and the pinned packages' own source)
| Claim | Result |
|---|---|
| CVE-2026-28277 (= GHSA-g48c-2wqr-h844 = PYSEC-2026-83) | Affects langgraph before 1.0.10, fixed in 1.0.10. Needs write access to the checkpoint store. Matches the T16 scenario |
| **New:** CVE-2026-27794 (GHSA-mhr3-j7m5-c7c9) | langgraph-checkpoint before 4.0.0: cache backends could fall back to pickle. Fixed in 4.0.0. Not in earlier drafts |
| **New:** CVE-2026-48775 (GHSA-fjqc-hq36-qh5p) | langgraph-checkpoint before 4.1.1: serializer could rebuild objects from tampered checkpoint bytes. Fixed in 4.1.1. Not in earlier drafts. Pin 4.1.1 or later (candidate below is 4.3.2) |
| `LANGGRAPH_STRICT_MSGPACK` | Exists in langgraph-checkpoint 4.3.2 and **defaults to false**, so it must be set |
| `JsonPlusSerializer(pickle_fallback=...)` | Default is False |
| Encrypted serializer | Reads `LANGGRAPH_AES_KEY`, 16, 24 or 32 bytes |
| Checkpoint tables | `checkpoint_migrations`, `checkpoints`, `checkpoint_blobs`, `checkpoint_writes`; thread_id column present, no tenant column |
| PostgresSaver connection | `from_conn_string` uses `autocommit=True`, as the architecture said |
| Versions resolve together | Yes, Python 3.12; `pip-audit` reports no known vulnerabilities for the set below |

Candidate pins, to be locked with hashes in Phase 1 (the resolver chose the supporting packages shown):
| Package | Version | Note |
|---|---|---|
| langgraph | 1.2.25 | Python 3.10 or later |
| langgraph-checkpoint | 4.3.2 | |
| langgraph-checkpoint-postgres | 3.2.1 | |
| langgraph-prebuilt | 1.1.3 | resolved |
| langsmith | 0.16.8 | Python 3.11 or later |
| langchain-core | 1.9.1 | resolved; Python 3.11 or later |
| ormsgpack 1.13.1, psycopg 3.3.9, psycopg-pool 3.3.3, pydantic 2.14.4 | | resolved |

So the project needs **Python 3.11 or later**. These were the newest versions on the check date; Phase 1 re-checks them first.

## C. Verification status on 6 Dec 2026
| Claim group | State |
|---|---|
| PostgreSQL: FORCE for owners, superuser and BYPASSRLS bypass, integrity checks bypass row security, default deny | Confirmed on postgresql.org (ddl-rowsecurity). FORCE, the foreign-key hazard, its tenant-qualified fix and transaction-local settings also exercised on PostgreSQL 16 |
| Checkpoint isolation design | Feasible on PostgreSQL 16 with the candidate pins (scripts in evidence/d01/). Formal CKPT tests in CI still to come |
| Checkpoint encryption | **Corrected:** primitive values and metadata are readable; unencrypted forged data was accepted until wrapped |
| Strict msgpack | A crafted os.system payload was blocked and no code ran; it returned raw arguments instead of raising |
| PYSEC-2026-2582 | **Corrected:** real; alias of CVE-2026-45134 (langsmith, fixed 0.8.0) |
| CVE-2026-41182 | New here: streamed tokens bypassed LangSmith output redaction (fixed 0.7.31 in Python) |
| LangSmith retention, upgrades, datasets, regions | Checked by search; confirm in the account before opt-in |
| LangSmith hook behaviour | Answered by the Phase 1 spike (see docs/LANGSMITH_INTEGRATION.md); deletion job and anonymizer still open |
| OWASP LLM Top 10 2026 list (LLM01 to LLM10) | Confirmed against the official GenAI-Security-Project repository |
| OWASP Agentic ASIxx, ASVS 5.0 chapter numbers, NIST CSF and AI RMF mappings | **Open.** Treat every identifier as a draft; close before Phase 1 exits |
| CVE-2026-27794 and CVE-2026-48775 | Taken from the 5 Dec PyPI check; not re-checked. pip-audit is clean on the pins |

## D. Phase 0 sign-off
- [ ] Revision 5 documents and BUILD_PLAN.md read and approved
- [ ] D-13 and D-14 chosen (or accepted as "decide before Phase 7" and "before the LangSmith account")
- [ ] Open rows in section C accepted as Phase 1 work
- [ ] Project plan matches BUILD_PLAN.md: 28 threats, Python 3.11 or later
- [ ] The open items from the plan (UI direction is on hold, D-20): accept V1 scope, confirm Docker Desktop runs on your laptop, keep Ollama as default model provider, and the NEXUS AI name check

## E. Phase 1 entry and exit
Phase 1 builds foundations only. Every step is explained first, in plain language, then built with tests.

Entry: section D complete.

Exit, security criteria:
- [x] Lock files with hashes, pins from section B re-checked (three pins moved later for D-22)
- [x] CI runs Semgrep, Bandit, pip-audit, JavaScript audit, Gitleaks, Trivy and TRACE-01 (.github/workflows/ci.yml)
- [x] CKPT spike done on real PostgreSQL; D-01 outcome recorded (gateway design proven; fallback not needed)
- [x] Queue benchmark done (QUEUE-01 to 04); D-18 outcome recorded (PostgreSQL queue; Redis and Celery not needed)
- [x] LangSmith spike answers the section C.1 questions (hooks, errors, attachments, streaming); anonymizer and deletion job remain open
- [x] Backup, encrypted dump and restore test run on the development stack (OPS-01, OPS-02, OPS-06, OPS-07; rows in docs/ops/restore-log.md)
- [x] Alert channel exists and OPS-05 passes (tested against fake servers; real delivery is untested, see PROJECT_STATUS.md)
- [x] CODEOWNERS and `docs/OWNERS.md` exist (OPS-04)
- [x] PROJECT_STATUS.md updated with links to the passing runs; only then may a control be called implemented

## F. Changes since revision 3
Revision 4 added decisions D-15 to D-20 and tests AUD-11 to 13, QUEUE-01 to 04, SLICE-01 to 03 and AI-13. It reported 114 tests and a BUILD_PLAN.md; the traceability script counts 108 and the file was not in the delivered archive.

Revision 5 adds BUILD_PLAN.md, decision D-21 and tests CKPT-08, AUD-14 and LS-04, for **111 tests and 28 threats**. It fixes the audit verifier's key trust, corrects the checkpoint encryption claim and restores PYSEC-2026-2582.
