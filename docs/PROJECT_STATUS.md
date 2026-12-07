# PROJECT_STATUS

Updated: 6 Dec 2026. Phase: **0 Specification, final review.**

## What exists
Documents only. **No code is implemented. No control is implemented.** A control moves to "implemented" only here, with a link to the passing CI run that proves it.

| Area | State |
|---|---|
| Requirements, scope, permission matrix | Written (project plan, revision 2) |
| Threat model | 28 threats (was 25: added audit tampering, backup failure, MFA recovery abuse), each with tests; traceability check written, not yet in CI (111 tests) |
| Security architecture, test plan, incident response, LangSmith, observability, evaluation | Revision 5 |
| Operational security, decisions, release checklist | Revision 5 |
| Build plan | BUILD_PLAN.md |
| Checkpoint design | Throwaway feasibility run only (evidence/d01/); not implemented |
| Code, database, CI, tests | Nothing yet |

## Open items
See PHASE0_REVIEW_CHECKLIST.md, sections C and E.

## Next
Phase 1 starts after sign-off. Each step is explained first, then built with tests.

## Log
- 5 Dec 2026: Revision 3 written from the seven requested refinements. Versions and advisories checked against PyPI data and package source; official LangChain, PostgreSQL, OWASP and NIST pages could not be reached and remain unverified.
- 5 Dec 2026: Revision 4. Added the vertical slice (Phase 2b), dual audit chain with independent verifier, anchor-failure and key-compromise handling, queue benchmark rule, investigation abstention metric. See BUILD_PLAN.md. Design work is on hold.
- 6 Dec 2026: Revision 5. Build plan written. Checkpoint feasibility run on PostgreSQL 16. Fixed audit key trust, checkpoint encryption claim and the LangSmith advisory list.
