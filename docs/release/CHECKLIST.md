# Release Checklist

Status: filled in for `v1.0.0-mvp` on 16 Dec 2026. This is a **demo release, not independently reviewed**. It is not
approved for real customers or real data: every line below that is not done blocks a production release.

| Gate | Evidence (CI run, file or report) | Done |
|---|---|---|
| All required CI checks green (isolation, approval, duplicate execution, journeys, scanners, TRACE-01) | The checks of [PR #43](https://github.com/MAYANK25K/nexus-ai/pull/43) and of `main` after its merge. Journeys are HTTP tests (`tests/test_screens_db.py`) and a manual run in headless Chrome on a fresh copy; Playwright journeys are deferred | [x] |
| verify_audit_chain clean on the release candidate | `python tools/demo.py verify` on a fresh demo database after the full journey: chains match the signed anchors; a hand-made edit was reported as tampering and, once undone, matched again | [x] |
| Restore test passed (OPS-02) with timings recorded | [restore-log.md](../ops/restore-log.md), row of 2026-12-16 (throwaway drill key). The drill's department check was wrong and is fixed in this release | [x] |
| Secret rotation drill for this release's secret (OPS-03) | Not done | [ ] |
| ZAP baseline, ZAP API scan and Schemathesis reports reviewed | Not done: dynamic scans are deferred by MVP_SCOPE.md | [ ] |
| SBOM produced | [sbom-v1.0.0-mvp.cdx.json](sbom-v1.0.0-mvp.cdx.json) (CycloneDX, 54 Python packages as installed from requirements.lock; one lock entry that exists only for browser-based Python is not in it); pip-audit found no known vulnerability | [x] |
| Risk register reviewed; no expired or unowned entry | Not done: needs the owner | [ ] |
| Open security alerts reviewed | No open `security-alert` issue on 16 Dec 2026. GitHub Dependabot alerts are switched off for the repository | [x] |
| Documents match the code; PROJECT_STATUS.md updated | README and PROJECT_STATUS.md in the release pull request | [x] |
| Backup contact named (required before any real customer) | Not named | [ ] |
| Data-processing and region statement ready (required before any tenant enables tracing) | Not written. Tracing is off by default and for synthetic data only (D-07, D-37) | [ ] |
