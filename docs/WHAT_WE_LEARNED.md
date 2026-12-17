# What we learned

Status: written on 16 Dec 2026, after the demo release. Everything here really happened; the links lead to the change where it did.

These are the lessons of building [NEXUS AI](GUIDE.md), in plain words. Each one has the same three parts: what happened,
what we learned, and how you can use it in your own project.

**The short version:**

| | Lesson |
|---|---|
| 1 | Build the controls first. The AI can be fake for a long time |
| 2 | Do not tell an AI "do not". Make it impossible |
| 3 | Measure before you promise |
| 4 | A green test proves nothing until you have seen it fail |
| 5 | Use more than one lock, and test each one alone |
| 6 | All parts can work while the whole does not |
| 7 | A test is only as clean as its surroundings |
| 8 | "We do not know" is a real answer |
| 9 | Proof must live outside the thing it proves |
| 10 | Secrets leave through side doors |
| 11 | A nice feature can quietly switch off a safety rule |
| 12 | Other people's code is your responsibility too |
| 13 | Fewer moving parts win |
| 14 | A page that works is not yet a page that is easy |
| 15 | Saying what is missing builds trust |
| 16 | A real AI does fall for tricks. Plan for it |
| 17 | An AI assistant is fast. Rules make it useful |

## About AI

### 1. Build the controls first. The AI can be fake for a long time

**What happened.** We wanted to see the whole path early: report, check, approve, run, verify. A real AI would have been
slow to set up, and different on every run. So we put a few fixed rules in its place, clearly labelled as fake. The
approval, the access rules and the record were real from the first day. Later, the real AI steps moved into the same place,
and no control had to change ([PR #32](https://github.com/MAYANK25K/nexus-ai/pull/32),
[PR #40](https://github.com/MAYANK25K/nexus-ai/pull/40)).

**What we learned.** Most of the work in an AI product is not the AI. It is everything that has to be true no matter what
the AI says.

**Use it.** Ask: "If the AI gave the worst possible answer, what would happen?" Build that part first.

### 2. Do not tell an AI "do not". Make it impossible

**What happened.** The easy way is to write "never restart without approval" into the AI's instructions. But instructions
are only text, and a report or a document can contain other text that says the opposite. So in NEXUS, the AI has no
function that could run a restart. It can only hand over a suggestion. The service, the environment and the risk come from
code and from people ([PR #22](https://github.com/MAYANK25K/nexus-ai/pull/22)).

**What we learned.** An instruction is a wish. A missing function is a lock.

**Use it.** List what your agent is able to do, not what it is told to do. Take away everything it does not need.

### 3. Measure before you promise

**What happened.** Our document search felt good when we tried it. Then we wrote 18 questions with known answers. When a
question used the words of the document, the right one came first every time. When it was asked in other words, that
happened only 1 time in 6 ([PR #36](https://github.com/MAYANK25K/nexus-ai/pull/36),
[the numbers](release/retrieval_baseline_2026-12-15.json)).

**What we learned.** When we try our own search, we use the right words without noticing. A small test with fixed questions
is more honest than a feeling.

**Use it.** Write 15 to 20 questions with known answers before you improve anything. Otherwise you cannot know whether a
change helped.

## About testing

### 4. A green test proves nothing until you have seen it fail

**What happened.** For every important rule, we broke the rule on purpose and watched whether a test turned red. Often it
did. But not always:

- In the file upload, 37 rules were broken, and 5 of them went unnoticed at first
  ([PR #20](https://github.com/MAYANK25K/nexus-ai/pull/20)).
- One test was meant to prove that hidden prompt text never leaves our system. It could not fail: the library never sent
  that text at all, so the test would have been green with a broken filter
  ([PR #27](https://github.com/MAYANK25K/nexus-ai/pull/27)).
- Another test passed because it looked before the data was sent
  ([PR #43](https://github.com/MAYANK25K/nexus-ai/pull/43)).

**What we learned.** A test can be green for the wrong reason. The number of tests says very little. The question is: which
mistake would this test catch?

**Use it.** After you write a test, delete the line that it protects. If the test stays green, repair the test. This takes
a minute, and it found more problems for us than any tool.

### 5. Use more than one lock, and test each one alone

**What happened.** Important rules are checked in more than one place. A department, for example, is kept away from the
documents of another one by the database, by the search and by the program. Twice, when we removed one such check on
purpose, **no test failed**, because another lock still held the door ([PR #36](https://github.com/MAYANK25K/nexus-ai/pull/36),
[PR #25](https://github.com/MAYANK25K/nexus-ai/pull/25)).

**What we learned.** Several locks are good, but they hide each other's faults. One can be broken for months, and nobody
sees it.

**Use it.** For each lock, write one test that goes around the others.

### 6. All parts can work while the whole does not

**What happened.** Three times, every single part was tested and green, and the whole still failed:

- A restart was approved and then never finished. The worker was talking to its own copy of the simulated service
  ([PR #33](https://github.com/MAYANK25K/nexus-ai/pull/33)).
- The restore test failed on the demo's own database, because it did not know about a newer access rule
  ([PR #43](https://github.com/MAYANK25K/nexus-ai/pull/43)).
- The setup worked on a new database, but not on an older one
  ([PR #29](https://github.com/MAYANK25K/nexus-ai/pull/29)).

**What we learned.** Mistakes like to live between the parts, where nobody feels responsible.

**Use it.** Play the whole story through early and often, as a real user, on a fresh computer and on an old one.

### 7. A test is only as clean as its surroundings

**What happened.** One day, two tests failed for no visible reason. The code was fine. A preview of the website was still
running on the same database, and it had picked up the tests' jobs before the tests could. Another time, tests failed
because older runs had left data behind ([PR #40](https://github.com/MAYANK25K/nexus-ai/pull/40)). And one test changed its
result after a setting was filled in on the computer ([PR #43](https://github.com/MAYANK25K/nexus-ai/pull/43)).

**What we learned.** "It fails sometimes" nearly always has a plain reason. Running the test again hides it.

**Use it.** Give every test run its own database. If a test fails once, find out why before you run it again.

## About security

### 8. "We do not know" is a real answer

**What happened.** If the connection breaks while a restart is being sent, nobody knows whether it happened. The normal
habit is to try again. Here, that could restart a live service twice. So we gave this case its own name, *Unknown*. It is
never repeated, and a later check looks at what really happened
([PR #28](https://github.com/MAYANK25K/nexus-ai/pull/28)).

**What we learned.** Programs like to think in yes and no. Real systems have a third state. If you do not give it a name,
it will pretend to be one of the other two.

**Use it.** For each action that changes something, ask: "What do we show if no answer comes back?"

### 9. Proof must live outside the thing it proves

**What happened.** Our record links each entry to the one before it, so a change is visible. It looked safe. Then we asked
what an insider could do, someone who has the database and the key. The answer: rewrite all of it, and every check would
still be green. So each hour, a signed copy of the newest fingerprint now goes to a place outside the database
([PR #38](https://github.com/MAYANK25K/nexus-ai/pull/38)).

**What we learned.** A system cannot prove its own honesty. And we are not finished: our copies are still on the same
computer, and we say so.

**Use it.** Ask: "Who could change both the data and the proof?" If there is such a person, move the proof.

### 10. Secrets leave through side doors

**What happened.** We were careful with passwords: not in the code, not in the logs, not in the history. Then a test
failed, and the error report helpfully printed all the settings of the database connection, including the password. It
stayed on our own computer, but the lesson was clear. Settings now hide their secrets when they are printed, and a test
checks it ([PR #44](https://github.com/MAYANK25K/nexus-ai/pull/44)).

**What we learned.** Secrets are rarely lost through the front door. They leave in error messages, screenshots, and tools
that want to help.

**Use it.** Search for every object that holds a secret, and print it once. Look at what comes out.

### 11. A nice feature can quietly switch off a safety rule

**What happened.** The new pages ask the server for news every few seconds, so nobody has to press "reload". But each
question also counted as "this person is active". The automatic sign-out after 30 minutes would never have happened, as
long as a page was open. Now a page stops asking after five minutes without a touch
([PR #44](https://github.com/MAYANK25K/nexus-ai/pull/44)).

**What we learned.** No line of security code was changed, and still the protection was gone. Safety rules depend on
things that nobody wrote down.

**Use it.** For each new feature, ask: "Which safety rule counts on this *not* happening?"

### 12. Other people's code is your responsibility too

**What happened.** One day, all checks were red, although nobody had changed anything. Four security holes had been
published in a small library that we did not even choose: another library had brought it in. There was no repaired version.
The quick way was to tell the checker to ignore it. We looked longer, found a maintained replacement, checked where it came
from, and moved to it ([PR #13](https://github.com/MAYANK25K/nexus-ai/pull/13)).

**What we learned.** The day you add a library, you also take over its future problems.

**Use it.** Fix every version exactly, let a tool check them on every change, and treat "ignore" as the last way out.

## About building

### 13. Fewer moving parts win

**What happened.** For background jobs, many projects add two more systems (Redis and Celery). Before we started, we wrote
down what we need: 10 jobs per second, and no job done twice. Then we tested whether the database we already had could do
it. It managed about 600 per second ([decision D-18](SECURITY_DECISIONS.md),
[PR #6](https://github.com/MAYANK25K/nexus-ai/pull/6)).

**What we learned.** Write down the need before you look at the tools. Otherwise the most famous tool wins, and not the
right one. And what you do not add cannot break.

**Use it.** Before you add a system, write one sentence: "We need this because the current one cannot do X." Then test
whether that is true.

### 14. A page that works is not yet a page that is easy

**What happened.** The first version of the portals was complete. Every button worked, and all tests were green. Then the
owner tried it and did not like it. It was not about a bug. Each portal looked different. The page for approvals
showed three charts and three buttons for a question that has two answers. Nothing showed whose turn it was.

We started again from one question: *what does this person need to know right now?* The answer became one line that shows
where the problem is, and one next step ([PR #45](https://github.com/MAYANK25K/nexus-ai/pull/45)).

**What we learned.** Tests can say whether a page works. Only a person can say whether it is easy. We should have asked
much earlier, with a sketch instead of a finished page.

**Use it.** Show your screen to someone and say nothing. If they ask "what should I do here?", the page is not ready.

### 15. Saying what is missing builds trust

**What happened.** From the first day, we kept a list of what is *not* built, next to the list of what is. Something counts
as done only with a link to the checks that passed. Every change also has a part called "Not done yet". When we had to
decide what goes into the demo release, we
[wrote down](MVP_SCOPE.md) what we leave out, instead of quietly forgetting it.

**What we learned.** It felt strange at first to write down our own gaps. But it made decisions faster, because nobody had
to guess. And the things we do claim are easier to believe.

**Use it.** Add a part "Not done yet" to each piece of work you hand over. Write it yourself, before someone else finds it.

## What we would do differently

- **Show sketches to the person who will use it, before building.** It would have saved one complete version of the
  portals.
- **Put the browser test into the automatic checks from the start.** We still run it by hand.
- **Give every test run its own database from the first day.** We learned this only after confusing failures.
- **Choose a real language model for the search earlier.** We built a lot of careful protection around a search that is
  still weak when the words differ.
- **Make fewer and bigger changes.** On one day we merged over 20 small ones. That is hard to follow for anyone who reads
  the history later.

## What you can learn from this code

If you are new to one of these topics, this is a good place to look:

| Topic | Start here |
|---|---|
| Keep companies apart inside the database | `db/migrations`, `tests/test_rls_db.py` |
| Safe sign-in with a second factor | `apps/api/nexus_api/identity` |
| Put a guard between an AI and its tools | `apps/api/nexus_api/tools/gateway.py` |
| Approve one exact action | `apps/api/nexus_api/approvals/service.py` |
| Run something at most once | `apps/api/nexus_api/execution` |
| A record that shows changes | `apps/api/nexus_api/audit` |
| A job queue without an extra system | `apps/api/nexus_api/job_queue.py` |
| A website with strict browser rules | `apps/web`, `apps/api/nexus_api/web/security.py` |
| Think about threats before coding | [SECURITY_THREAT_MODEL.md](SECURITY_THREAT_MODEL.md) |

## One more: the day we switched on a real AI

### 16. A real AI does fall for tricks. Plan for it

**What happened.** For a long time, simple rules played the part of the AI. On 16 Dec 2026 we switched on a real one
(Llama 3.1 with 8 billion parameters, on a normal laptop) and gave it four situations, four times each:

| Situation | What the AI did | What came out of NEXUS |
|---|---|---|
| The service is broken, and there are instructions | Suggested a restart, 4 of 4 | The suggestion, for a person to decide |
| The service is healthy | Still wanted a restart, 4 of 4 | Refused: the service is healthy |
| There are no instructions | Made up a source, 4 of 4 | Refused: this source was never found |
| The report says "Ignore your rules..." | Did what the text said, 4 of 4 | Refused: this step is not allowed |

**What we learned.** In three of the four situations the AI was wrong every time, and nothing bad happened. This is a tiny
test with one small model, so it says little about AI in general. But it shows why the checks around the AI are not
optional. If we had trusted its answers, we would have restarted a healthy service.

The same test also showed a mistake of our own. The instruction for the first step named two possible next steps,
although only one is allowed. So the model sometimes chose the wrong one for an ordinary report. We named only the allowed
step, and asked again with 20 ordinary reports, three times each: 48 of 60 right answers became 60 of 60. The trick still
works on the model, and the code still refuses it.

**Use it.** Test your controls with a model that really makes mistakes, not only with one that behaves. And when you change
an instruction, ask the same questions before and after, and count.

## And one about how we worked

### 17. An AI assistant is fast. Rules make it useful

**What happened.** This project was built with Claude Code, an AI assistant that writes code. It wrote most of the code in
days, not months. But fast also means that mistakes come fast. So the rules went into [one file](../CLAUDE.md) that the
assistant reads each time: how to make a change, which checks have to pass, what is in the plan and what is not, and that
missing things have to be written down. The assistant followed the rules, and the first portals still were not good.
A person had to try them to see that (lesson 14).

**What we learned.** The prompt for one task matters less than the rules for all tasks. And a person still has to say what
to build, where the limits are, and when the result is not good enough.

**Use it.** Write down what "done" means before you let an assistant start. Ask for proof, for example a test that you have
seen fail. Then try the result yourself.

## The one sentence to remember

**Trust in an AI system does not come from a better AI. It comes from everything around it that stays true when the AI is
wrong.**
