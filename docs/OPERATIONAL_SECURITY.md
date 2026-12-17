# Operational Security

Status: design document from Phase 0 (revision 5). What is built today, with proof, is in PROJECT_STATUS.md.

All numbers marked "proposed" are starting values. They are tuned from measurement and recorded in SECURITY_DECISIONS.md. Tool names were proposals. Where the build chose differently, it says so: backups use RSA-OAEP with AES-GCM instead of `age` (ops/crypto.py), and Dependabot opens the update pull requests (.github/dependabot.yml).

## Limitation
With one developer, one person owns every duty below. That is stated, not hidden. Naming a backup contact is a release blocker before any real customer.

## Backups
| Item | Rule |
|---|---|
| What | PostgreSQL (all schemas), uploaded files, audit anchors, non-secret configuration. Not Redis (rebuildable) and not secrets |
| How | Nightly logical dump with `pg_dump`, then encrypted before it leaves the host. Built with RSA-OAEP and AES-GCM; `age` was the first proposal. A scheduled nightly run is not set up yet, `python -m ops.backup run` is started by hand |
| Encryption keys | The host holds only the public key. The private key is held offline in two places, never on the database host or in the backup location |
| Location | A second location that application credentials cannot reach. In development a second local volume, labelled as not independent |
| Credentials | Write-only for the backup job. Deleting or overwriting backups needs a separate credential held by the owner. Object lock where the storage supports it |
| Retention | 7 daily, 4 weekly, 3 monthly (proposed) |
| Targets | Recovery point 24 hours, recovery time 4 hours (proposed; measured by OPS-02) |
| Audit | Audit tables and anchors are copied to the same independent location, so the chain can be checked against copies the database owner could not edit |
| Alert | No successful backup for 26 hours raises an alert (OPS-06) |

## Restore testing
Frequency: on the development stack in Phase 1, before every release, and at least quarterly.
1. Restore the newest backup into a scratch environment, using only the offline private key.
2. Run migrations check, RLS-DB and AUD-01, and `tools/verify_audit_anchors.py --database <scratch>` against the anchors (AUD-08, D-35).
3. Compare row counts with the source and record elapsed time.
4. Destroy the scratch environment and record the result in `docs/ops/restore-log.md`.

The tool `ops/restore.py` does steps 1 and 4 and checks the tables and their row security. It deletes its copy at the end, so steps 2 and 3 need a restore by hand.

Once a quarter the private key's recovery is tested too: a person who holds only the offline copy must be able to decrypt a test backup.

## Secret rotation
Intervals are proposed. Rotation also happens at once on suspected exposure, a verified Gitleaks finding, a person leaving, or closure of an incident that touched the secret.

| Secret | Held in | Interval | Notes |
|---|---|---|---|
| Runtime database passwords (nexus_app, nexus_auth, nexus_checkpoint, nexus_audit_verify) | Secret store | 90 days | Create new, deploy, restart rolling, drop old |
| nexus_owner credentials | Outside running services | 90 days | Used only by migrations |
| Session and CSRF signing keys | Secret store | 90 days | Two keys valid at once (key_id) for the idle-timeout period. Built so far: sessions are random tokens stored as hashes, and there is one CSRF key (NEXUS_CSRF_KEY) with no key_id yet |
| Audit HMAC key | Secret store | 12 months, or on suspicion | New events use the new key_id. Retired keys are kept to verify old events. Rotation is an audit event |
| Anchor signing key | Secret store | 12 months | Public keys are archived with the anchors; each fingerprint is also published outside the application (AUD-14) |
| TOTP encryption key | Secret store | 12 months | Re-encrypt on rotation |
| Checkpoint encryption key | Secret store | 12 months | The gateway takes the key as an argument (`CheckpointGateway(conninfo, key)`); the running application does not use checkpoints yet, so no setting holds it. Whether the pinned serializer can read old and new keys together was not tested. If not, rotation invalidates open threads |
| Backup key pair | Offline, public key on host | 12 months | New recipient added. Old private key kept until the backups it protects expire |
| LangSmith API keys (one per environment) | Secret store | 90 days | |
| Model provider, SMTP and MCP service credentials | Secret store | 90 days | |
| CI secrets | CI secret store | 90 days | Also after any dependency incident |

Procedure: generate, store, deploy with overlap, verify (OPS-03), revoke the old one, write an entry in `docs/ops/rotation-log.md` (what, when, why, who). Secrets are never put in prompts, graph state, logs or traces.

## Dependency ownership
- **Owner:** the repository maintainer, named in `CODEOWNERS` and `docs/OWNERS.md`. A backup is named before any real customer.
- **Pinning:** lock files with hashes for Python and JavaScript. GitHub Actions pinned by commit. The database image is pinned by digest. There is no image of our own to rebuild yet.
- **Updates:** Dependabot opens pull requests for GitHub Actions, the database image and the web packages. Python packages are updated by hand. Each change must pass the whole CI, including isolation, checkpoint and audit tests, because LangGraph and LangSmith upgrades change behaviour that security depends on.
- **Cadence:** scanners daily, update review weekly, pin refresh monthly, runtime end-of-life check (Python, Node, PostgreSQL, base images) quarterly.
- **Watch list with advisory subscriptions:** langgraph, langgraph-checkpoint, langgraph-checkpoint-postgres, langsmith, langchain-core, FastAPI, PostgreSQL. The first draft also listed SQLAlchemy, Next.js, Celery and Redis; the build uses none of them.
- **Fix targets (proposed):** critical and exploitable here, 2 working days; other critical and high, 7 days; medium, 30 days; low, the next monthly refresh. Missing a target needs a risk-register entry with owner, reason and expiry.

## Security alert handling
One alert channel, set up in Phase 1 (a private issue label `security-alert` plus email; Grafana alerts join in Phase 8).

| Source | Examples | Starting severity |
|---|---|---|
| CI scanners | Semgrep, Bandit, pip-audit, Trivy, Gitleaks | By finding rating; a verified live secret is SEV1 |
| Advisories | GitHub Dependabot alerts, advisories for the watch list | By rating and by whether our code uses the affected path |
| Application monitoring | Auth failure spikes, denied tool calls, unknown executions, egress blocks | SEV2 unless exposure is known |
| Audit verifier | Chain failure, anchor mismatch | SEV1 |
| Anchoring | Anchor write failed; none for 6 hours | SEV2; high and critical executions pause at 6 hours |
| Backup and operations | Missing or stale backup, restore failure | SEV2 |

Handling: acknowledge; classify with the severity table in INCIDENT_RESPONSE.md; open a tracking item; decide fix, mitigate or accept (acceptance only through the risk register); close with evidence; review open alerts every week. High findings unanswered after one working day go to the backup contact once one is named. Alerts are never muted without a register entry. A synthetic alert is sent in Phase 1 and after every change to alert routing (OPS-05).

## Auditor verification (AUD-07, AUD-08, D-35)
The auditor needs read access to the anchor folder, the trust list received from the key owner outside the application,
and the read-only `nexus_audit_verify` login. No audit key is needed.
```
python tools/verify_audit_anchors.py --anchors <anchor folder> --trust-list <trust list .json> [--database <name>] [--chain <uuid>]
```
Exit code 0: every chain matches every trusted anchor. 2: tampering (SEV1, follow the T26 recovery). 4: some anchors
were rejected (unsigned, unknown key, bad signature, unreadable line) or none is trusted, so nothing is proven
independently. 1: usage or setup error. The output lists, per chain, the last anchored sequence number and the newer
events not anchored yet, and every hour without a trusted anchor.
