# NEXUS AI

A multi-tenant IT-operations platform where AI agents investigate and propose, and people approve before anything runs.

**Status:** Phase 1 (foundation). Phase 0 documents are in [`docs/`](docs/); start with `docs/PROJECT_STATUS.md`.

| Folder | What lives there |
|---|---|
| `apps/api` | The backend (FastAPI), built from Phase 2 |
| `apps/web` | The five portals (Next.js), built from Phase 6 |
| `worker` | Background jobs that run approved actions |
| `infra` | Docker Compose and other setup that makes every machine the same |
| `tests` | Checks that must pass before anything merges |
| `docs` | Specifications, threat model, security decisions, build plan |
| `design` | Clickable UI prototypes for the five portals |
