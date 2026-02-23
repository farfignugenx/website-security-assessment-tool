# Blue Team Website Assessment Tool (PowerShell)

Defensive website assessment utility designed for **blue team workflows**, stakeholder reporting, and repeatable remediation tracking.

## GitHub About (Short Description)

PowerShell blue-team website assessment tool that generates executive and technical reports with scope-aware passive and authorized-active assessment modes.

## Pinned Features

- Dual assessment modes: `Passive` and `AuthorizedActive` (`-CrossingLineMode`)
- Stakeholder-friendly reporting: executive brief + technical remediation plan
- Structured outputs for pipelines: `JSON`, `CSV`, `SARIF`, and scan-to-scan deltas
- Governance controls: policy exceptions, customer profiles, finding catalog overrides

This repository is portfolio-ready and demonstrates:
- Security assessment automation in PowerShell
- Robust reporting for technical and non-technical audiences
- Operational guardrails (scope control, mode gating, evidence artifacts)
- Repeatable outputs for engineering follow-through

## Key Capabilities

- Multi-phase website and external-surface assessment
- Plain-language executive summary + technical implementation summary
- Structured artifacts (`JSON`, `CSV`, `SARIF`) for engineering pipelines
- Policy exceptions / accepted-risk support
- Customer profile branding and terminology overrides
- Scan-to-scan finding deltas (`new`, `resolved`, `unchanged`)

## Assessment Modes

The tool supports two operator-facing modes:

- `-PassiveMode`
  - Runs non-intrusive checks only
  - Disables active modules (Nikto, Nmap probing, sensitive path probing, active method/API probes, etc.)
  - Use when you need conservative external visibility without active security testing

- `-CrossingLineMode` (alias for authorized active assessment)
  - Runs passive checks plus active testing modules
  - Requires explicit authorization from the asset owner

Equivalent explicit mode parameter:
- `-AssessmentMode Passive`
- `-AssessmentMode AuthorizedActive`

## Responsible Use

Use only on systems you are explicitly authorized to assess.

See: `docs/LEGAL_AND_ETHICAL_USE.md`

## Quick Start

### 1) Prerequisites

- PowerShell 7+ (recommended) or Windows PowerShell 5.1
- Optional but recommended:
  - Nmap for network service discovery
  - Nikto for active web testing

### 2) Passive Assessment (Safe Default)

```powershell
.\blue_team_assessment.ps1 `
  -TargetUrl "https://example.com/" `
  -PassiveMode `
  -SaveArtifacts
```

### 3) Authorized Active Assessment

```powershell
.\blue_team_assessment.ps1 `
  -TargetUrl "https://example.com/" `
  -CrossingLineMode `
  -SaveArtifacts `
  -WebAppTest `
  -ScanDiscoveredHosts `
  -PathDiscoveryMode Standard `
  -NmapExe "C:\Program Files (x86)\Nmap\nmap.exe"
```

### 4) With Customer/Profile Controls

```powershell
.\blue_team_assessment.ps1 `
  -TargetUrl "https://example.com/" `
  -CrossingLineMode `
  -SaveArtifacts `
  -PolicyFile ".\examples\policy_exceptions.example.json" `
  -CustomerProfileFile ".\examples\customer_profile.example.json" `
  -FindingCatalogFile ".\examples\finding_catalog_overrides.example.json"
```

## Outputs

When `-SaveArtifacts` is enabled, each run creates a dedicated artifacts folder with:
- `Assessment_Report.html`
- `Executive_Brief.html`
- `findings.json`, `findings.csv`, `findings.sarif`
- `findings_summary.json`, `finding_diff.json`, `coverage.json`
- Additional raw evidence files from enabled phases

See: `docs/REPORT_OUTPUTS.md`

## Repository Layout

```text
.
├── blue_team_assessment.ps1
├── examples/
├── scripts/
├── tests/
└── docs/
```

## Running Static Tests

```powershell
# If needed
Install-Module Pester -Scope CurrentUser -Force

Invoke-Pester .\tests\BlueTeamAssessment.Static.Tests.ps1
```

## Documentation Index

- Usage guide: `docs/USAGE.md`
- Troubleshooting: `docs/TROUBLESHOOTING.md`
- Report anatomy: `docs/REPORT_OUTPUTS.md`
- Legal/ethical boundaries: `docs/LEGAL_AND_ETHICAL_USE.md`
- Project roadmap/PRD: `docs/PRD_BlueTeamAssessment_Roadmap.md`

## License

MIT License (see `LICENSE`)

## Pre-Publish Guard

This repository includes a secret/key guard that blocks commits and pushes when staged files contain `.env` files, private keys, or likely credential material.

Install hooks after `git init`:

```powershell
./scripts/install-prepublish-guard.ps1
```

Optional allowlist file:
- `.guard-allowlist` with one regex per line (use sparingly and keep patterns precise)
