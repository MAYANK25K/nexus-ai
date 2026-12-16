# NEXUS AI

**AI agents find the problem and suggest a fix. A person says yes before anything runs. Every step is recorded.**

NEXUS AI is a platform for IT teams. When something breaks, an employee reports it in their own words, NEXUS checks the
service and reads the approved instructions, and a manager decides with one clear question. Only then does the fix run,
once, and NEXUS checks that it worked.

![The manager sees one question: restart payments-api?](docs/images/06-decide.png)

> **Status: demo release (`v1.0.0-mvp`). Not for real customers or real data.** The service it restarts is a
> simulation, the default "AI" is a rule-based stand-in, and nobody outside the project has reviewed the security.
> What is built and what is not is listed in [PROJECT_STATUS](docs/PROJECT_STATUS.md).

## Read more

| I want to | Read |
|---|---|
| Understand the whole project, from the problem to the code | [**The complete guide**](docs/GUIDE.md) |
| Know what went wrong and what we learned | [**What we learned**](docs/WHAT_WE_LEARNED.md) |
| Run it on my computer | [Run the demo](#run-the-demo), below |
| Check what is really built | [Project status](docs/PROJECT_STATUS.md), with a link to the proof for every control |
| See how it is built, and why | [The pictures](#how-it-works) and [our choices](#the-choices-we-made-and-why), below |

## Why this project

AI agents can now do things, not only answer questions. In IT operations that is useful and dangerous at the same time:
the same agent that can restart a broken service can also restart the wrong one, or do it twice, or be tricked by a
sentence hidden in a document.

Most demos show what an agent can do. NEXUS is about the other half: **how to let an agent help without trusting it
blindly.** The [guide](docs/GUIDE.md#1-the-problem) explains the need in more detail.

## How it works

**The whole story in one picture.** Read it by the numbers, 1 to 8.

![A report goes from the employee to the IT operator. NEXUS checks the service and suggests a fix. A manager says yes or no. Only after a yes does NEXUS restart the service, once, and check it again.](docs/images/architecture-simple.svg)

Think of a hospital. NEXUS is the assistant who reads the file and suggests a treatment. The doctor decides. And
everything is written in the patient's file.

## What is inside

**The same system with every part.** Read it from top to bottom. Click it to make it bigger.

![The website, the front door, the thinking side, the acting side, the service, the database, and what is kept outside the database](docs/images/architecture-detailed.svg)

The most important line is the one between **blue** and **yellow**. On the blue side, the AI thinks and suggests. On the
yellow side, things really happen, and there is no AI there. The only way across is a person asking, and another person
saying yes.

What each part does, and where its code is: [How it works inside](docs/GUIDE.md#5-how-it-works-inside).

## The choices we made, and why

**To keep people safe**

| We chose | Because |
|---|---|
| **A person says yes first** | A wrong restart can stop a whole shop. Asking costs a minute |
| **The AI only suggests** | An AI can be wrong, or be tricked by a sentence in a document. What it cannot do, nobody can trick it into doing |
| **You cannot approve your own request** | Two pairs of eyes see more than one. It is the same reason a bank wants two signatures |
| **A yes is for one exact action, once** | Like a cheque: the name and the amount are fixed, and you can cash it one time |
| **"We do not know" is an allowed answer** | If the connection breaks, trying again could restart the service twice. NEXUS looks first |
| **A record that shows changes** | A diary that anyone can quietly rewrite proves nothing |

**To keep it simple**

| We chose | Instead of | Because |
|---|---|---|
| **One database for everything** (PostgreSQL) | Three separate systems | One thing to run, protect and back up. It also keeps companies apart by itself |
| **A simple stand-in for the AI at first** | A real AI model from day one | It is free and always answers the same, so we could test the safety first. A real model can be switched on |
| **Everything on your own computer** | A cloud service | No bill, and no data leaves the machine |
| **One question on each screen** | Charts and dashboards | When something is broken, people need the next step, not ten graphs |
| **A plain React website** | Next.js | One server to protect, not two |

The longer list, with the exact reasons: [tools](docs/GUIDE.md#6-the-tools-and-why-we-chose-them) and
[decisions](docs/SECURITY_DECISIONS.md).

## Screenshots

| | |
|---|---|
| **Employee:** say what is wrong, in your own words<br/>![Report form](docs/images/02-report.png) | **IT Operator:** one suggested fix, one next step<br/>![Suggested fix](docs/images/05-suggested-fix.png) |
| **Manager:** confirm the exact action with a code<br/>![Confirm with a code](docs/images/08-confirm.png) | **Result:** it ran once and was checked again<br/>![Fixed](docs/images/09-fixed.png) |
| **Admin:** people, roles and sign-in codes<br/>![People and access](docs/images/11-admin.png) | **Auditor:** can this record be trusted?<br/>![Audit record](docs/images/12-audit.png) |

More pictures, in the order of the story, are in the [guide](docs/GUIDE.md#3-a-problem-from-start-to-finish).

## Run the demo

Everything runs on your own computer. No cloud service and no payment.

**You need:** Python 3.11 or newer, Node.js 22 or newer, Docker Desktop (running), and an authenticator app on your
phone, for example Google Authenticator.

```powershell
git clone https://github.com/MAYANK25K/nexus-ai.git
cd nexus-ai
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.lock

python tools/demo.py setup     # once: settings, database, five accounts (passwords are printed once), website
python tools/demo.py start     # then open http://127.0.0.1:8000/
```

On macOS or Linux, use `source .venv/bin/activate` instead of the `Activate.ps1` line. The demo was only tried on
Windows.

Use the address exactly as written (`127.0.0.1`, not `localhost`).

**Then try the story:**

| Sign in as | Do this |
|---|---|
| `employee@demo.nexus.test` | Type "Customers cannot pay at checkout" and press "Send to IT" |
| `operator@demo.nexus.test` | Choose `payments-api` under Production, "Check it", then "Ask a manager to approve" |
| `manager@demo.nexus.test` | Read what each answer leads to, "Approve restart", tick the box, type a new code |
| `admin@demo.nexus.test` | See the people. Reset a sign-in code or change a role |
| `auditor@demo.nexus.test` | Press "Check it now" to test the record |

Everyone except the employee scans a QR code at the first sign-in. Each 6-digit code works once, so wait for the next
one if a code is refused. Sign out between people, or use separate browser profiles.

| Other commands | |
|---|---|
| `python tools/demo.py verify` | Check the audit record from outside the website |
| `python tools/demo.py passwords` | New passwords for the five accounts, if you lost them |
| `python tools/demo.py stop` | Stop the database. Ctrl+C stops the website |

Something does not work? See [If something goes wrong](docs/GUIDE.md#if-something-goes-wrong).

## Built with

Python and FastAPI, PostgreSQL 16 with pgvector, LangGraph, React and TypeScript, Docker.
[Why each one](docs/GUIDE.md#6-the-tools-and-why-we-chose-them).

| Folder | What lives there |
|---|---|
| `apps/api` | The server: sign-in, approvals, agents, audit record |
| `apps/web` | The website: one portal for each role |
| `db` | Database roles, access rules and migrations |
| `ops` | Backups, restore test, alerts, logs |
| `tools` | The demo and the audit checkers |
| `tests` | Checks that must pass before anything is merged |
| `docs` | This guide, the threat model, the decisions and the evidence |
| `design` | The first prototypes. The look was replaced later |

**For developers:** `python -m pip install --require-hashes -r requirements-dev.lock`, then `python -m pytest -q`. For
the website: `npm ci` and `npm test` in `apps/web`.
