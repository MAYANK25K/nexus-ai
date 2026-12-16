# AI Observability

Status: design document from Phase 0 (revision 5). What is built today, with proof, is in PROJECT_STATUS.md.

## Four records, four jobs
| Record | Question | Audience | Authoritative |
|---|---|---|---|
| audit_events (PostgreSQL) | Who did what? | Auditor, Org Admin | Yes |
| agent_runs, agent_steps (PostgreSQL, row security) | What did the agent do in my tenant? | In-app screens | Yes for run state. Built as the `workflow_runs` table and the audit events; there are no tables with these two names |
| OpenTelemetry, Prometheus, Grafana | Is the system healthy? | Operators | No |
| LangSmith | Why did the AI behave this way? | Engineers | No |

One correlation ID links all four.

## Trace hierarchy
```text
request
  supervisor.route
  knowledge.agent
    retrieval.rewrite
    retrieval.keyword
    retrieval.vector
    retrieval.rerank
    llm.answer
    citations.check
  it_operations.agent
    tool.read_health
    tool.read_logs
    llm.diagnose
    proposal.validate
  approval.wait        (the run ends here)
resume                 (linked by thread and correlation ID)
  tool.restart
  verify.health
  llm.report
```
A wait can last hours, so it is not one open span.

## Metadata
| Key | Example |
|---|---|
| environment | staging |
| agent_name, agent_version | it_operations, 3 |
| prompt_version | git commit and LangSmith commit hash |
| model, provider | llama3.1:8b, ollama |
| workflow_version | incident@2 |
| execution_status | succeeded, failed, unknown |
| evaluation_run | ID or empty |
| tenant_ref | keyed hash of tenant ID, only if policy permits |
| correlation_id | random ID |

No names, emails, tenant names, ticket text or hostnames. The tenant key is held server-side and can be rotated.

## What is inspected where
| Need | LangSmith | Without LangSmith |
|---|---|---|
| Routing analysis | Supervisor run | agent_steps route and reason code |
| Retrieval and reranking | Child runs with chunk IDs and scores | Retrieval log table |
| Tool calls | Tool runs | Audit and execution tables |
| Failure analysis | Filter by status and version | OpenTelemetry trace and run steps |

Production tracing is off by default, so every failure must be diagnosable from our own records.

## Metrics and alerts
Run success and failure, human intervention rate, denied tool calls, unknown executions, approval backlog and age, tokens and cost per run, latency, retrieval empty rate, trace send failures, budget use. Security and operations: audit chain verification result and age, newest backup age, recovery-code uses and MFA reset requests, security alert delivery.

## Redaction for logs and spans
The same projection rules apply to logs and OpenTelemetry attributes. Request bodies, prompts and document text are not recorded.
