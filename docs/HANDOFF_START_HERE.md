# NEXUS AI: handoff for a fresh Claude conversation

## How to use this
Start a new chat, attach this zip (or the folder), and paste this one line:

> Read START_HERE.md first, then continue the NEXUS AI project from exactly where it stopped. Do not start Phase 1 coding until I say "start Phase 1".

Everything below is what Claude needs to continue without re-asking.

## Who and what
- User: Mayank Milind Kamble, full-stack JavaScript developer (React, Next.js, Node, Python, PostgreSQL). Wants things **explained**: why each step is done, beginner-readable code, tests, and PROJECT_STATUS.md kept current.
- Goal: build 3 B2B AI projects one at a time, **planning first, code later**. Project 1 = **NEXUS AI**, a multi-tenant IT-operations platform. No deadline.
- Projects 2 and 3 (not started): Autonomous Finance Agent, AI Sales and Voice Agent.

## Where the project stands
- **Phase 0 (specification) is at revision 5 and waits for the user's sign-off.** Documents are in `phase0_docs/docs/`: BUILD_PLAN, SECURITY_* (architecture, decisions, test plan, threat model with 28 threats), AI_EVALUATION_STRATEGY, AI_OBSERVABILITY, LANGSMITH_INTEGRATION, INCIDENT_RESPONSE, OPERATIONAL_SECURITY, PHASE0_REVIEW_CHECKLIST, PROJECT_STATUS. 111 planned tests. `tools/check_traceability.py` checks threats against tests.
- **Phase 1 must not start** until the user says "start Phase 1". Before that the user still has to: (1) pick the UI direction, (2) run `docker run hello-world` and report the result, (3) confirm the default Ollama model. Decisions D-13 and D-14 are deferred.
- When Phase 1 starts, first explain step 1 (repository layout, locked dependencies, Docker Compose) and why, before changing any file.

## Approved V1 stack
Next.js + TypeScript + Tailwind; FastAPI modular monolith; PostgreSQL + pgvector with forced row-level security; LangGraph; Celery/Redis (or a PostgreSQL queue, benchmarked in Phase 1); LangSmith (off in production by default); Ollama default model; simulated MCP ops server. Phases 0 to 9, with a phase 2b vertical slice ("stub the intelligence, never the controls").

## Roles and agents
5 roles: Employee, IT Operator, Manager, Org Admin, Auditor. 3 agents: Supervisor, Knowledge, IT Operations.

## Non-negotiable approval rules (the UI must make these visible)
Requester is never the approver; fresh MFA within 5 minutes; payload hash lock (exact action shown); expiry (30 min for high risk); "Simulated environment" label; untrusted log text shown as data and never followed; an unknown execution state is never retried; if unclear, mark unknown.

## UI direction: what the user said, in order
1. Does NOT want generic "AI slop" UI. Wants it to suit the IT-operations use case, with real usability.
2. **Liked the 9 "Docket" images** (`design/liked_9_docket_images/`): every role page, light paper for information and a dark panel for actions with consequences. Palette: BG #EDF0F4, PAPER #FFFFFF, INK #141C2B, MUTE #4F5B6E, LINE #D5DCE5, BLUE #1D4ED8, RED #B3202F, GREEN #12694A, AMBER #7A4D00; dark #18223A. **Fonts: Figtree (body), Red Hat Display (headings), Red Hat Mono (data).** The user wants these back.
3. Liked the **flight-strip** idea (queue as strips with risk bar and time-left) and the **three futures** idea (Approve / Reject / Do nothing on one time axis, with an expiry line). See `design/flight_strips_and_three_futures/`.
4. Wants **separate portals** per role in production: Employee, IT, Manager are never on the same page.
5. Latest direction: **practical, more information from less content, not cluttered, easy for the end user, still elegant.**
6. Latest build (`design/portals/`, three clickable HTML files): nexus-employee (Help), nexus-operator (Operations), nexus-manager (Approvals). The idea added: **the "missing something" was the past and the proof afterwards.** One "What happened" chart on the left, three futures on the right, and after approval the dashed goal line becomes the real measured result ("Promise kept"). Details are one tap away (Why we think so, What we do not know, checks).
7. The user has NOT yet said which design to lock. Ask what to change, then do the **Admin and Auditor portals** in the same style, then a manager phone layout.

## Known gaps in the prototypes
Static demo data; three files do not share state (a "Prototype only" bar simulates the other roles); other strip rows are placeholders; no admin or auditor portal yet; no phone layout for the manager; no keyboard or screen-reader testing; no tablet width. The failure lines in "three futures" are goals, not predictions, and the product must label them that way.

## Working style the user likes
Lead with the answer; short, plain language; explain why; show multiple options when choosing a design; be honest about limits; do not drag planning on. Reviews from ChatGPT are sometimes pasted for a second opinion.

## Rebuilding the portals
`design/portal_source/build.py` embeds fonts from `@fontsource/figtree`, `@fontsource/red-hat-display`, `@fontsource/red-hat-mono` (npm). Run `python3 build.py nexus-manager:"NEXUS Approvals":manager.js` after fixing the font path inside the script. The built HTML files in `design/portals/` already work on their own.
