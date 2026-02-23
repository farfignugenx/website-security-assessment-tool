# Report and Artifact Outputs

## Human-readable outputs

- `Assessment_Report.html`
  - Plain-English executive summary
  - Technical summary
  - Prioritized fixes and retest checklist
  - Detailed findings and evidence mapping

- `Executive_Brief.html`
  - Short version for leadership/stakeholders

## Machine-readable outputs

- `findings.json`: Full finding objects
- `findings.csv`: Flat export for spreadsheets and ticketing
- `findings.sarif`: SARIF v2.1.0 for tooling integration
- `findings_summary.json`: Risk totals and summary metrics
- `finding_diff.json`: New/resolved/unchanged compared to previous run
- `coverage.json`: What ran, skipped, failed

## Governance and integrity outputs

- `metadata.json`: Run metadata and option summary
- `commandline_redacted.txt`: Safe commandline reconstruction
- `artifact_manifest.json`: Evidence file hashes/sizes for integrity checks
- `policy_config_effective.json`: Effective policy (if policy file used)

## Why this matters for engineering teams

These outputs support:
- Evidence-backed remediation
- Consistent retest workflows
- CI/CD and ticketing ingestion
- Auditability across repeated runs
