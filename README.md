# NEXUS AI

A multi-tenant IT-operations platform where AI agents investigate and propose, and people approve before anything runs.

**Status: MVP demo release (`v1.0.0-mvp`). Not independently reviewed. Not for real customers or real data.**
The service it restarts is a simulation, and the default "AI" is a rule-based stand-in. What is and is not built is
listed in [`docs/PROJECT_STATUS.md`](docs/PROJECT_STATUS.md).

## Run the demo

Everything runs on your own computer. No cloud service and no payment.

You need: Python 3.11 or newer, Node.js 22 or newer, Docker Desktop (running) and an authenticator app on your phone.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.lock

python tools/demo.py setup     # once: settings, database, demo accounts (passwords are printed once), website
python tools/demo.py start     # then open http://127.0.0.1:8000/
```

`setup` fills only the settings that are missing in `.env` and never prints them. Use the address exactly as written
(`127.0.0.1`, not `localhost`). The demo has its own database (port 5434), separate from any development database.

### The demo, step by step

Five accounts: `admin@`, `employee@`, `operator@`, `manager@` and `auditor@demo.nexus.test`. Each one opens its own
portal. At the first sign-in everyone except the employee scans a QR code with the authenticator app and enters the
6-digit code. Each code works once, so wait
for the next one if a code is refused.

| Who | Does what |
|---|---|
| employee | Types "Customers cannot pay at checkout" and presses Send |
| operator | Chooses `payments-api` under Production, "Check it", then "Ask a manager to approve" |
| manager | Reads what each choice leads to, "Approve restart", ticks the box and enters a new code |
| manager or operator | After a few seconds the page says the service is healthy |
| admin | Sees the people, and can reset a sign-in code or change a role |
| auditor | Reads the record of every step and presses "Check it now" |

Sign out between people, or use separate browser profiles.

Then check the audit trail (the tamper-evident record of every step):

```powershell
python tools/demo.py verify
```

It should end with "every chain matches the trusted anchors". Forgot the passwords? `python tools/demo.py passwords`.
Stop the website with Ctrl+C and the database with `python tools/demo.py stop`.

## Watch the AI steps in LangSmith (optional)

Off by default. The free Developer plan needs no card; without one, LangSmith stops accepting traces at its monthly
limit (5,000) instead of charging. **Do not add a card.** Check the current terms on their
[billing page](https://docs.langchain.com/langsmith/billing) before you start.

1. Sign up at https://smith.langchain.com and create an API key (Settings, API Keys).
2. Add these lines to your own `.env` (never put the key in a chat, a commit or a screenshot):

```
NEXUS_ENV=staging
NEXUS_LANGSMITH_API_KEY=your-key
NEXUS_LANGSMITH_SAMPLING=1.0
NEXUS_LANGSMITH_POLICY=redacted_content
# only if your account is in the EU region:
# NEXUS_LANGSMITH_URL=https://eu.api.smith.langchain.com
```

3. Restart the website and run an investigation. In LangSmith, the `default` project shows the `supervisor` run with
   its `router`, `investigation` and `remediation` steps.

You will see the steps, timings and codes, but not the incident or runbook text: it is replaced by its length and a
fingerprint before anything leaves your computer. Use made-up data only. To switch it off again, remove the lines.

## Use a real local model (optional)

Install [Ollama](https://ollama.com), pull a model, and add to `.env`: `NEXUS_LLM=ollama`,
`NEXUS_OLLAMA_URL=http://127.0.0.1:11434`, `NEXUS_CHAT_MODEL=llama3.1:8b`. Its answers have not been evaluated; the
same controls apply to them.

## Where things are

| Folder | What lives there |
|---|---|
| `apps/api` | The backend (FastAPI), the agents and the plain HTML screens |
| `db` | Database roles, row-level security and migrations |
| `ops` | Backups, restore drill, alerts, logs |
| `tools` | Demo setup, audit verifiers and other command-line helpers |
| `infra` | Docker Compose |
| `tests` | Checks that must pass before anything merges |
| `docs` | Specifications, threat model, security decisions, build plan, release evidence |
| `apps/web` | The five portals in React |
| `design` | The first clickable prototypes (the look was replaced, see D-20) |

Developers: `python -m pip install --require-hashes -r requirements-dev.lock`, then `python -m pytest -q`.
