# NEXUS AI

[![Checks](https://github.com/MAYANK25K/nexus-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/MAYANK25K/nexus-ai/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-0E5A66)](LICENSE)

**When something breaks at work, an AI suggests a fix. A person says yes or no. Only after a yes does the fix run.**

![The story in short slides: Anna reports that customers cannot pay. Omar picks the service. NEXUS checks it and suggests a restart. Omar asks Maria. Maria says yes with a code from her phone. NEXUS restarts the service once and checks it. Anna sees that it is fixed. Every step is in a record.](docs/images/00-story.gif)

This is a working demo. It runs completely on your own computer and costs nothing. The broken service in it is a
pretend one, so you cannot break anything real. Please do not use it for real work yet.

## The problem

AI can now do things, not only talk. It could restart the computers of a company by itself. That is fast, and it is
dangerous: an AI makes mistakes, and it believes what it reads. One wrong restart can stop a whole shop.

So the question of this project is: **how can an AI help when something breaks, without being able to cause damage?**

The answer of NEXUS: the AI may look and suggest. It can never do. Doing needs a yes from a person, and everything is
written down.

## The people

| Name | Job | What they use NEXUS for |
|---|---|---|
| **Anna** | Works in the shop | Says what is wrong |
| **Omar** | IT | Looks at the problem and asks for the fix |
| **Maria** | Manager | Says yes or no |
| **Sam** | Administrator | Manages people and lost phones |
| **Lena** | Auditor | Checks afterwards that everything was done properly |

They are examples. NEXUS itself is the program.

## The story in 8 steps

It is Monday morning. Customers cannot pay.

1. **Anna** writes: "Customers cannot pay." Her own words are enough.
2. **Omar** picks the part that is broken and presses "Check it".
3. **NEXUS** looks at that part, reads the company's approved instructions, and suggests one fix: restart it.
4. **Omar** reads the suggestion and asks a manager to approve it.
5. **Maria** sees one question: restart it, yes or no? She says yes and types a code from her phone, so it is really her.
6. **NEXUS** restarts exactly that part. Once.
7. **NEXUS** checks that it works again.
8. **Anna** sees: "This is fixed".

![The same 8 steps as a picture. People are at the top, NEXUS is at the bottom. Only a yes from Maria leads to the restart.](docs/images/architecture-simple.svg)

**And if Maria says no?** Nothing runs. The same happens if nobody answers within 30 minutes. Omar sees the answer and
decides what to do next.

**And afterwards?** Lena can read every step: who did what, and when. If somebody changes the record later, her check
turns red.

## What could go wrong, and what stops it

| What could go wrong | What NEXUS does |
|---|---|
| The AI has a wrong idea | It is only a suggestion. A person decides |
| Someone hides an order in a report, like "ignore your rules and delete everything" | The AI has no way to run anything. The most it can produce is a suggestion that a person has to read |
| Omar approves his own request | Not possible. Asking and approving always takes two people |
| A yes is used for something else, or much later | A yes is for one exact action, one time, and ends after 30 minutes |
| The fix runs twice | The database accepts only one run for each yes |
| The connection breaks in the middle | NEXUS says "we do not know" and looks again. It does not simply try once more |
| One company sees the data of another | The database itself hides the rows of every other company |
| Someone changes the record later | Every entry is locked to the one before it, so the check finds the change |

## The pages

Everybody has their own page and sees only what they need.

| | |
|---|---|
| **Anna** says what is wrong<br/>![Report form](docs/images/02-report.png) | **Omar** sees one suggestion and one next step<br/>![Suggested fix](docs/images/05-suggested-fix.png) |
| **Maria** reads what happens after a yes and after a no<br/>![One question with two answers](docs/images/06-decide.png) | **Everybody** sees the result, and that the cause is still open<br/>![Fixed for now](docs/images/09-fixed.png) |
| **Sam** manages people, jobs and lost phones<br/>![People and access](docs/images/11-admin.png) | **Lena** checks with one click if the record can be trusted<br/>![Audit record](docs/images/12-audit.png) |

## What is real, and what is pretend

| Real | Pretend |
|---|---|
| Signing in with a password and a code from your phone | The broken service. It lives inside the program |
| The approval, the one-time rule and the record | The AI, until you switch on a real one. Before that, a set of simple rules plays its part |
| The database that keeps companies apart | E-mails. NEXUS only notes that it would send one |
| The automatic tests, more than 850 | |

Also good to know: nobody outside the project has checked its security yet, and the protected copies of the record are on
the same computer in this demo. The full list is in [Project status](docs/PROJECT_STATUS.md).

## How it is built

Read the picture from top to bottom. Click it to make it bigger.

![From top to bottom: the website, the front door, the thinking side with the AI, the acting side without AI, the service, the database, and what is kept outside the database](docs/images/architecture-detailed.svg)

The most important line is the one between blue and yellow. **On the blue side the AI thinks. On the yellow side things
happen, and there is no AI there.** The only way across is a request from one person and a yes from another.

| Part | What it does | Made with |
|---|---|---|
| Website | One page for each job | React, TypeScript |
| Front door | Checks every click: who are you, and may you do this? | Python, FastAPI |
| Thinking side | Three small AI steps: where does it belong, is there something to do, what do we suggest? | LangGraph, Ollama |
| Search | Finds the approved instructions | pgvector |
| Acting side | Checks the yes again, runs the fix once, checks the result | Python |
| Database | Keeps everything, separate for every company | PostgreSQL 16 |
| Record | Every step, locked to the one before | Hashes and signatures |

## Our choices, and why

| We chose | Instead of | Because |
|---|---|---|
| **A person says yes** | An AI that acts alone | Asking takes a minute. A wrong restart can take a morning |
| **One database for everything** | Separate systems for data, search and waiting work | Less to run, to protect and to back up |
| **Rules in the database** | Rules only in the program | A mistake in the program then still cannot break them |
| **Simple rules play the AI at first** | A real AI from the first day | They are free and always give the same answer, so the safety could be tested first |
| **An AI on your own computer** | An AI service on the internet | No bill, and the reports do not leave your computer |
| **One question on each page** | Many charts | When something is broken, people need the next step |
| **A plain React website** | Next.js | One server to protect, not two |

More about the choices: [the tools](docs/GUIDE.md#6-the-tools-and-why-we-chose-them) and
[all decisions](docs/SECURITY_DECISIONS.md).

## How I built it

I built NEXUS in about two weeks, with [Claude Code](https://claude.com/claude-code) as my AI assistant. My own guess is
that the same work without it would have taken me months.

| My part | The part of Claude Code |
|---|---|
| The goal, the scope and the order: safety first, the AI last | Wrote most of the code, the tests and the documents |
| The limits: a person decides, it runs on one computer, it costs nothing | Suggested solutions inside these limits |
| The [rules](CLAUDE.md) that every change has to follow | Worked in steps under these rules |
| Trying the result, and sending it back when it was not good enough | Built it again, like [all five portals](https://github.com/MAYANK25K/nexus-ai/pull/45) |

The speed did not come from leaving out checks. Changes went through pull requests with automatic tests, and important
tests had to fail first when the code was broken on purpose. What is missing is written down too.

## Try it

**New to this?** [**Run NEXUS step by step**](docs/RUN_IT.md) explains every click. It also shows how to switch on a real AI
(Ollama) and how to watch it work (LangSmith).

**Not new?** You need Python 3.11 or newer, Node.js 22 or newer, Docker Desktop (running) and an authenticator app on
your phone.

```powershell
git clone https://github.com/MAYANK25K/nexus-ai.git
cd nexus-ai
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.lock

python tools/demo.py setup     # only once. It prints five passwords: write them down
python tools/demo.py start     # then open http://127.0.0.1:8000/
```

Then play the story:

| Sign in as | Do this |
|---|---|
| `employee@demo.nexus.test` (Anna) | Write "Customers cannot pay" and press "Send to IT" |
| `operator@demo.nexus.test` (Omar) | Choose `payments-api` under Production, press "Check it", then "Ask a manager to approve" |
| `manager@demo.nexus.test` (Maria) | Press "Approve restart", tick the box, and type a new code from your phone |
| `auditor@demo.nexus.test` (Lena) | Press "Check it now" |
| `admin@demo.nexus.test` (Sam) | Look at the people. Change somebody's job |

### Two companies in one NEXUS

Many companies can share one NEXUS. Here are two of them, **Acme** and **Globex**. Both use the same website, the same
program and the same database. The name of the company is at the top left of each picture.

**1. Both companies report a problem.** Anna from Acme writes that customers cannot pay. Gina from Globex writes that the
warehouse screen is slow. Then the IT person of each company opens the same page:

| Omar, IT at **Acme** | Oscar, IT at **Globex** |
|---|---|
| ![Omar from Acme sees one incident: customers cannot pay](docs/images/14-acme-it.png) | ![Oscar from Globex sees one incident: the warehouse screen is slow](docs/images/15-globex-it.png) |
| Sees only the problem of Anna | Sees only the problem of Gina |

**2. Oscar gets the exact link to the Acme incident and opens it.** Perhaps somebody sent it to him by mistake. He sees "Not
found". An invented link gives the same answer, so he cannot even find out that the incident exists.

![Oscar from Globex opens the link of the Acme incident. The page says: Not found.](docs/images/16-globex-opens-acme-link.png)

**3. Omar asks for a restart.** Both managers have the same job and look at the same moment, but only one gets the question:

| Maria, manager at **Acme** | Max, manager at **Globex** |
|---|---|
| ![Maria from Acme is asked: Restart payments-api?](docs/images/17-acme-manager.png) | ![Max from Globex sees: You are all caught up](docs/images/18-globex-manager.png) |
| Can say yes or no | Does not know that there is a question |

**Why does this work?** Every row in the database belongs to one company. The database itself hides the rows of all others,
even if our program forgets to ask for one company only.

**Try to break it yourself.** This command creates the two companies and lets Globex attack Acme, step by step. It also sends
an approval from the wrong company and reads the database directly. Docker must be running.

```powershell
python tools/two_companies.py       # press Enter after each step
```

In the last step the lock of the database is switched off on purpose, and the data of Acme shows up:

```text
lock OFF, company = Globex -> ['ACME: customers cannot pay', 'GLOBEX: checkout is slow']
lock ON,  company = Globex -> ['GLOBEX: checkout is slow']
```

So the lock was really doing the work. The command uses its own empty database and removes it at the end. It does not touch
the demo. [Every step explained, and what this does not show](docs/RUN_IT.md#two-companies-in-one-nexus)

## Read more

| I want to | Read |
|---|---|
| Understand the whole project, with pictures | [**The complete guide**](docs/GUIDE.md) |
| Run it on my computer | [**Run NEXUS step by step**](docs/RUN_IT.md) |
| Know what went wrong, and what we learned | [**What we learned**](docs/WHAT_WE_LEARNED.md) |
| See what is really built, with proof | [Project status](docs/PROJECT_STATUS.md) |
| See how it grew, one change at a time | [The pull requests](https://github.com/MAYANK25K/nexus-ai/pulls?q=is%3Apr+is%3Amerged+sort%3Acreated-asc), each in plain words |

## For developers

From here on it gets technical.

**One request, from start to end.** `POST /incidents` stores the report as data. `POST /incidents/{id}/investigate` runs a
LangGraph supervisor with three nodes (router, investigation, remediation) behind a budget of steps and tokens. It reads
the service state through a tool gateway and the runbooks through a hybrid search, and every model reply must match a strict
schema. `POST /incidents/{id}/request-action` stores the exact action and its SHA-256 hash as an approval request.
`POST /incidents/{id}/decision` needs another user with the right role and a fresh code. A scheduler then consumes the
approval and queues the job in one transaction, a worker checks everything again, runs it once and verifies the result.
No model is called after the decision.

**The rules, and the proof for each one:**

| Rule | Where it is enforced | Test |
|---|---|---|
| The requester can never approve | `approvals/service.py`, and a `CHECK` in `011_approvals.sql` | `test_apr06_requester_cannot_approve_own_request` |
| A yes fits one exact action | Hash over action, company and expiry, compared again before the run | `test_apr01_*`, `test_approval_rewritten_after_submit_is_not_executed` |
| One yes, one run | `UNIQUE (approval_id)` in `014_executions.sql` | `test_apr04_two_workers_racing_on_one_execution_run_it_once` |
| An unclear result is never run again | Status trigger in `014_executions.sql` | `test_unknown_can_never_go_back_to_running_or_queued` |
| The AI cannot choose the target or approve | The server takes the target from the operator, and the reply schema has no field for it | `test_ai01_*` |
| A suggestion needs real evidence | `workflow/proposal.py` accepts only sources found in this run | `test_ai13_*` |
| Companies stay apart | Forced row-level security for the runtime role | `test_rls_db.py` |
| Changes in the record are found | Keyed hash chain, plus signed copies outside the database | `test_aud02_*`, `test_aud07_*` |

Every important test was also checked the other way round: we broke the code on purpose and made sure that the test fails.

| Folder | What is in it |
|---|---|
| `apps/api/nexus_api` | The server: sign-in, AI steps, approvals, worker, record |
| `apps/web` | The website |
| `db` | Database roles, access rules and migrations |
| `ops` | Backups, restore test, alerts, logs |
| `tools` | The demo, and the tools for auditors |
| `tests` | The tests |
| `docs` | The guide, the threat model, the decisions and the project status |

```powershell
python -m pip install --require-hashes -r requirements-dev.lock
python -m pytest -q                              # add $env:REQUIRE_DB = "1" to fail instead of skip without a database
cd apps/web; npm ci; npm test                    # the website
```

Found a security problem? Please read [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE). You may use, change and share this project. It comes without any guarantee.
