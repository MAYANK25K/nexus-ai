# Release Checklist

Status: Phase 0 template. Nothing here has been run yet. Each line needs an evidence link; a line without one blocks the release.

| Gate | Evidence (CI run, file or report) | Done |
|---|---|---|
| All required CI checks green (isolation, approval, duplicate execution, journeys, scanners, TRACE-01) | | [ ] |
| verify_audit_chain clean on the release candidate | | [ ] |
| Restore test passed (OPS-02) with timings recorded | | [ ] |
| Secret rotation drill for this release's secret (OPS-03) | | [ ] |
| ZAP baseline, ZAP API scan and Schemathesis reports reviewed | | [ ] |
| SBOM produced | | [ ] |
| Risk register reviewed; no expired or unowned entry | | [ ] |
| Open security alerts reviewed | | [ ] |
| Documents match the code; PROJECT_STATUS.md updated | | [ ] |
| Backup contact named (required before any real customer) | | [ ] |
| Data-processing and region statement ready (required before any tenant enables tracing) | | [ ] |
