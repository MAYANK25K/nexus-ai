# NEXUS AI: notes for someone taking over

Status: written at the end of Phase 0 as a handoff and updated on 16 Dec 2026. The first two sections now describe the project as it is. The UI sections are history: they explain where the portal design came from.

## Where to start
Read README.md, then docs/GUIDE.md, then docs/PROJECT_STATUS.md (what is built, with links, and what is not). The decisions are in docs/SECURITY_DECISIONS.md. The rules for working on the project are in CLAUDE.md.

## Who and what
- Owner: Mayank (GitHub MAYANK25K), a full-stack JavaScript developer (React, Next.js, Node, Python, PostgreSQL). Wants things **explained**: why each step is done, beginner-readable code, tests, and PROJECT_STATUS.md kept current.
- Goal: build 3 B2B AI projects one at a time, **planning first, code later**. Project 1 is **NEXUS AI**, a multi-tenant IT-operations platform. No deadline.
- Projects 2 and 3 (not started): Autonomous Finance Agent, AI Sales and Voice Agent.

## Where the project stands
- Phases 0, 1, 2 and 2b are done (tags v0.1.0, v0.2.0, v0.3.0). The MVP demo release is tagged `v1.0.0-mvp`; the React portals were added after it. It is a demo, **not independently reviewed**, and not approved for real customers or real data.
- Next, as listed in PROJECT_STATUS.md: knowledge quality, agents with a real model and evaluation, emergency approval, audit export with independent storage (D-13), then hardening and v1.0.0.
- Open decision that needs the owner: D-13 (where independent backups and audit anchors live), D-14 (LangSmith region), a named backup contact, and the NEXUS AI name check before anything is public.

## What was built (the stack)
FastAPI (a modular monolith) with PostgreSQL 16 and pgvector under forced row-level security; a PostgreSQL job queue (no Redis or Celery); LangGraph for the supervisor; React and TypeScript with Vite for the portals (not Next.js, D-38); LangSmith tracing that is off by default; Ollama as an optional local model (a rule-based fake is the default); a simulated MCP ops server. The test ids and decisions are in docs/SECURITY_TEST_PLAN.md and docs/SECURITY_DECISIONS.md.

## Roles and agents
5 roles: Employee, IT Operator, Manager, Org Admin, Auditor. 3 agents: router (supervisor), investigation, remediation.

## Non-negotiable approval rules (the UI must make these visible)
Requester is never the approver; fresh MFA within 5 minutes; payload hash lock (exact action shown); expiry (30 min by default); "Simulated environment" label; untrusted log text shown as data and never followed; an unknown execution state is never retried; if unclear, mark unknown.

## UI direction: what the owner said, in order (history)
1. Does NOT want generic "AI slop" UI. Wants it to suit the IT-operations use case, with real usability.
2. **Liked the 9 "Docket" images** (`design/liked_9_docket_images/`): every role page, light paper for information and a dark panel for actions with consequences. Palette: BG #EDF0F4, PAPER #FFFFFF, INK #141C2B, MUTE #4F5B6E, LINE #D5DCE5, BLUE #1D4ED8, RED #B3202F, GREEN #12694A, AMBER #7A4D00; dark #18223A. **Fonts: Figtree (body), Red Hat Display (headings), Red Hat Mono (data).** The user wants these back.
3. Liked the **flight-strip** idea (queue as strips with risk bar and time-left) and the **three futures** idea (Approve / Reject / Do nothing on one time axis, with an expiry line). See `design/flight_strips_and_three_futures/`.
4. Wants **separate portals** per role in production: Employee, IT, Manager are never on the same page.
5. Latest direction: **practical, more information from less content, not cluttered, easy for the end user, still elegant.**
6. Latest build (`design/portals/`, three clickable HTML files): nexus-employee (Help), nexus-operator (Operations), nexus-manager (Approvals). The idea added: **the "missing something" was the past and the proof afterwards.** One "What happened" chart on the left, three futures on the right, and after approval the dashed goal line becomes the real measured result ("Promise kept"). Details are one tap away (Why we think so, What we do not know, checks).
7. The owner tried the prototypes on 16 Dec 2026 and did not like their look. D-20 now describes the layout that replaced them, and the five portals in `apps/web` follow it.

## Known gaps in the old prototypes
Static demo data; three files do not share state (a "Prototype only" bar simulates the other roles); other strip rows are placeholders; no phone layout for the manager; no keyboard or screen-reader testing; no tablet width. The failure lines in "three futures" are goals, not predictions, and the product must label them that way.

## Working style the owner likes
Lead with the answer; short, plain language; explain why; show multiple options when choosing a design; be honest about limits; do not drag planning on. Reviews from other AI tools are sometimes pasted in for a second opinion.

## Rebuilding the old prototypes
These are the first clickable files in `design/portals/`, not the real portals (those are in `apps/web`). `design/portal_source/build.py` embeds fonts from `@fontsource/figtree`, `@fontsource/red-hat-display`, `@fontsource/red-hat-mono` (npm). Run `python3 build.py nexus-manager:"NEXUS Approvals":manager.js` after fixing the font path inside the script. The built HTML files in `design/portals/` already work on their own.
