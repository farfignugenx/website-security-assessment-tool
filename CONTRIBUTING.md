# Contributing

## Scope

This project focuses on defensive external security assessment automation and reporting.

## Contribution priorities

- Reliability and deterministic output
- Clear reporting language for mixed audiences
- Safer defaults and scope guardrails
- Better test coverage for regressions

## Development workflow

1. Create a branch.
2. Make focused changes.
3. Run static tests:
   - `Invoke-Pester .\tests\BlueTeamAssessment.Static.Tests.ps1`
4. Validate PowerShell parsing:
   - `[System.Management.Automation.Language.Parser]::ParseFile(...)`
5. Open a PR with before/after behavior notes.

## Rules

- Do not include customer data, reports, or scan artifacts in commits.
- Keep defaults conservative and legally safe.
- Maintain compatibility with existing report artifacts where practical.
