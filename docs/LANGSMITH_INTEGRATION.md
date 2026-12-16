# LangSmith Integration

Status: built and tested against a fake endpoint. The controls in layers 1 to 7 live in `apps/api/nexus_api/observability/langsmith/`, and the spike results are at the end. The real LangSmith service has not been contacted. The supervisor run is traced only when someone switches it on (decision D-37; how to: README.md).

## Role
LangSmith is the AI debugging and evaluation workspace for the engineering team. OpenTelemetry stays for system telemetry. PostgreSQL stays the business audit log. Tenants never get LangSmith access.

## Module
`apps/api/nexus_api/observability/langsmith/`
| File | Duty |
|---|---|
| config.py | Typed settings per environment |
| gate.py | Decides whether this run may be traced |
| projection.py | Builds the allowlisted view of inputs, outputs, errors and metadata |
| client.py | One configured Client; no other code creates one |
| metadata.py | Metadata schema and tenant pseudonym |
| runtime.py | Reads NEXUS_LANGSMITH_POLICY and the other settings and gives the supervisor a tracer (D-37) |

The first draft also planned `feedback.py` (annotation) and `retention.py` (deletion requests). They are not built: nothing is annotated, and a deletion request has to be made by hand in LangSmith.

## Privacy architecture
Layers, applied in order:
1. **Gate.** Global LANGSMITH_TRACING stays off. A run is traced only inside `tracing_context(enabled=True, client=...)`, after the gate checks environment, tenant policy and sampling.
2. **Never in state.** Secrets and credentials are not placed in prompts or graph state.
3. **Allowlist projection.** Only named fields leave. Document text, log lines and free incident text are replaced by IDs, lengths, scores and hashes.
4. **Client hooks.** hide_inputs, hide_outputs and hide_metadata apply the projection.
5. **Pattern backstop.** Secret and PII patterns run over what remains.
6. **Fail closed.** If projection raises, the payload is dropped.
7. **Proof.** Tests capture the outbound bytes at a fake endpoint and search for canaries.

Two published SDK flaws show why layer 7 inspects bytes rather than trusting settings. CVE-2026-41182: streamed token events bypassed `hide_outputs` (Python fixed in 0.7.31). CVE-2026-45134: pulling a public prompt deserialized an untrusted manifest (fixed in 0.8.0). The version floor is langsmith 0.8.18; the pin is 0.16.12 (moved from 0.16.8 for decision D-22, spike tests re-run and passing). LS-04 covers streaming.

Documented limits that shape this: the SDK anonymizer takes precedence over hide_inputs and hide_outputs, is skipped for a side when LANGSMITH_HIDE_INPUTS or _OUTPUTS is true, and walks 10 levels by default. The masking page does not say how errors or attachments are handled. So we do not rely on the anonymizer alone: the Phase 1 spike must show which hook covers every outbound field, attachments are never sent, and exceptions are replaced by error codes before they reach a traced function.

## Tenant policy
| Level | Leaves the application | Default |
|---|---|---|
| off | Nothing | Production |
| metadata_only | Timings, status, versions, token counts | Opt-in |
| redacted_content | Projected content after redaction | Opt-in under a written data-processing policy |

Opt-out takes effect on the next run and triggers a deletion request for that tenant's pseudonym.

Built so far: one setting for the whole process (`NEXUS_LANGSMITH_POLICY`, default `off`), not one per tenant, and no automatic deletion request (D-37).

## Environments
| Environment | Tracing | Data | Sampling start |
|---|---|---|---|
| Local | Off. The gate refuses `local`; to try tracing, use `NEXUS_ENV=staging` with made-up data | Synthetic only | 1.0 |
| Test and CI | Off; fake endpoint | Synthetic | none |
| Staging | On, redacted_content | Synthetic | 1.0 |
| Production | Off | Per tenant policy | 0.1 once enabled |

Separate project and API key per environment. Sampling is set on the Client (tracing_sampling_rate).

## Reliability and usage
Tracing errors never fail a user request. Sends are bounded and non-blocking. Trace volume and send failures are metrics, with a monthly budget alert.

## Retention, deletion, residency
- Cloud retention: base 14 days. LangChain's usage page says the SaaS maximum for extended traces became 180 days on 14 September 2026; some other pages still say 400. Confirm in the account before any tenant opts in.
- Adding feedback, an automation flag or a review-queue entry can upgrade a trace to extended retention. Do not annotate production traces without checking.
- Datasets keep copies indefinitely, so the 180-day rule for evaluation data (D-06) needs our own deletion job.
- Deletion by trace ID or metadata is not immediate: LangChain documents a weekend job with no confirmation. Our process queries again afterwards and records the result.
- Listed cloud regions are GCP US, GCP EU, GCP APAC and AWS US. Region migration is not supported, and some authentication and billing data is stored outside the region. No India region is listed. Choose the region before creating the organisation, and tell customers where data goes.
- Self-hosted LangSmith is the route if data may not leave the customer's environment; it is an enterprise offering and outside V1.

## Access
Named engineers only, least privilege, MFA on the LangSmith account, keys held in the secret store and rotated. Access reviewed each phase.

## Prompts
Git is the source of truth. A release step publishes prompts to LangSmith and records the commit hash as prompt_version. Running services never pull prompts, which removes a remote change path and the risk of deserializing an untrusted manifest.

## Verify in Phase 1
Hook coverage for errors and attachments; tracing_context behaviour with LangGraph streaming and Celery threads; sampling behaviour with automatic tracing; pinned SDK version. The spike answered the first and last of these (see the results below). Celery is not used.

## Sources
- https://docs.langchain.com/langsmith/mask-inputs-outputs
- https://docs.langchain.com/langsmith/conditional-tracing
- https://docs.langchain.com/langsmith/sample-traces
- https://docs.langchain.com/langsmith/data-purging-compliance
- https://docs.langchain.com/langsmith/security-overview
- https://docs.langchain.com/langsmith/regions-faq
- https://docs.langchain.com/langsmith/usage-and-billing
- https://docs.langchain.com/langsmith/manage-prompts-programmatically
- https://github.com/advisories/GHSA-g48c-2wqr-h844 (the advisory PyPI lists for CVE-2026-28277; not opened in the review)
- https://nvd.nist.gov/vuln/detail/CVE-2026-28277

## Review status of the claims in this document
Checked by search on 6 Dec 2026: the two SDK advisories above (OSV and advisory mirrors), the retention tiers, automatic upgrades, dataset retention, the region list and the lack of region migration (LangChain documentation and knowledge base). CVE-2026-28277 was checked on 5 Dec against PyPI data.

Still to prove against the pinned SDK in the Phase 1 spike: hook and anonymizer precedence, the 10-level walk, error and attachment handling, streaming events, and what the deletion job really removes.

## Spike results (Phase 1, Step 6, langsmith 0.16.8, fake endpoint)

What the tests proved (`tests/test_langsmith_privacy.py`, LS-01 to LS-04, 16 tests today; each searches the bytes that left the application):

| Question | Result |
| --- | --- |
| Do `hide_inputs`, `hide_outputs`, `hide_metadata` cover what we need? | They cover inputs, outputs and metadata only |
| Are error messages covered? | **No.** An exception message was sent in clear text with the hooks on |
| Are tags covered? | **No.** Tags were sent in clear text |
| Are attachments covered? | **No.** Attachment bytes were sent in clear text |
| Are run names covered? | **No.** The name is sent as given |
| Does LangChain add other fields? | Yes: a `serialized` description of each component (prompt text, settings) |
| Do streamed tokens leak? | Not in 0.16.8 in our tests, and we additionally keep only the event name and time |
| What fixes the gaps? | `process_buffered_run_ops`, which sees every run just before it is sent. We keep an allowlist of run fields, clear tags and attachments, replace errors by a code, force plain names, and drop content if anything fails |
| What does the code do besides? | Errors become codes before the SDK sees them; attachments are refused; only the observability module may import the SDK |

Still open (not tested, needs the real service or the anonymizer): anonymizer precedence and its 10-level walk (we do not use the anonymizer; our own projection stops at 6 levels and drops the content), and what the deletion job removes. The real account, region (D-14) and retention are still to be confirmed before any opt-in.


Correction: revision 4 removed PYSEC-2026-2582 as unmatched. It exists: it is an alias of CVE-2026-45134 (https://osv.dev/vulnerability/PYSEC-2026-2582).
