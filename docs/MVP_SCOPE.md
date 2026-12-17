# MVP Scope

Status: Decided 15 Dec 2026. Applies after Phase 2b; BUILD_PLAN.md order is unchanged, deferred items keep their place there.

## Why
The goal is a demo-ready release: the benchmark workflow running end to end with real controls. Each phase after 2b takes only what makes that demo credible. Everything else is deferred and listed under "Not implemented yet" in PROJECT_STATUS.md, never silently dropped.

## Rule for every task
1. If a task is in the "MVP" column below, build it.
2. If it is in the "Deferred" column, do not build it. Add or keep a line for it in PROJECT_STATUS.md, "Not implemented yet".
3. If it is in neither column, ask before building.

## Scope by phase
| Phase | MVP (build) | Deferred (after MVP) |
|---|---|---|
| 2b Vertical slice | Everything: SLICE-01 to 03, APR-01, 02, 04 to 08, 10, 11, MFA-06, TOOL-01, 03, AUD-12, RLS-WORKER | Nothing |
| 3 Knowledge | FILE-01, 02; one seeded approved runbook; RAG-01, RAG-02, RAG-03; hybrid search without reranking | Reranking, version conflict notes, staleness notes, retrieval baseline beyond one recorded run |
| 4 Agents and tools | A real supervisor with routing and investigation agents replacing the fixed fake model behind the same controls; TOOL-02, TOOL-04 | AI-01 to 13 beyond what the slice needs, ranked-hypothesis depth, investigation baseline |
| 5 Approvals and execution | Expiry, duplicate decision and execution blocks, reconciler for unknown state (APR-03, 09, 12), APR-13 as "path switched off" | Emergency approval path itself, duplicate execution tabletop |
| 6 Core screens | Plain accessible forms for Employee (report), IT Operator (investigate, request), Manager (approve); WEB-02 | Playwright role journeys, keyboard audit, visual design (D-20) |
| 7 Admin and audit | Standalone audit verifier for auditors (AUD-07, 08) built on tools/verify_audit_chain.py | Admin and Auditor screens, export UI, D-13 independent storage (stays open) |
| 8 Evaluation and observability | Keep the LangSmith privacy layer (LS-01 to 06) green; LOG-01 | Experiments, dashboards, regression gates, baselines |
| 9 Hardening and release | All CI scanners green; one restore drill rerun on the release build; release labelled "not independently reviewed" | Dynamic scans, outside security review |

After this scope was written, the React portals (D-38) were built too. The table lists "visual design" as deferred; the portals replaced that line, and the plain pages stay. PROJECT_STATUS.md has the current list.

## Demo definition of done
- A fresh database, one command to seed, one command to start.
- The benchmark workflow runs from the three forms: report, investigate, approve, simulated restart, verify, audit.
- The audit verifier reports the chain intact, and reports tampering after a manual edit.
- PROJECT_STATUS.md lists every deferred item.
