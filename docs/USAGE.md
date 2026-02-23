# Usage Guide

## Core Command

```powershell
.\blue_team_assessment.ps1 -TargetUrl "https://example.com/"
```

## Recommended Profiles

### Passive (non-intrusive)

```powershell
.\blue_team_assessment.ps1 `
  -TargetUrl "https://example.com/" `
  -PassiveMode `
  -SaveArtifacts
```

### Authorized active

```powershell
.\blue_team_assessment.ps1 `
  -TargetUrl "https://example.com/" `
  -CrossingLineMode `
  -SaveArtifacts `
  -WebAppTest `
  -PathDiscoveryMode Standard
```

If your environment needs an explicit Nmap location, add:

```powershell
-NmapExe "C:\Program Files (x86)\Nmap\nmap.exe"
```

## Important Parameters

- `-TargetUrl`: Required target URL
- `-AssessmentMode`: `Passive` or `AuthorizedActive`
- `-PassiveMode`: Convenience switch for passive mode
- `-CrossingLineMode`: Convenience switch for authorized active mode
- `-SaveArtifacts`: Save full run evidence to a per-run folder
- `-ApexDomain`: Explicit scope boundary for host discovery
- `-PathDiscoveryMode`: `Basic`, `Standard`, or `Deep`
- `-WebAppTest`: Enable Nikto-based active web testing
- `-NmapExe`: Explicit Nmap path override

## Optional Governance Inputs

- `-PolicyFile`: Accepted-risk/suppression policy
- `-CustomerProfileFile`: Report wording/branding overrides
- `-FindingCatalogFile`: Finding dictionary overrides

Example files are in `examples/`.

## Wrapper Scripts

- `scripts/run_passive_assessment.ps1`
- `scripts/run_authorized_active_assessment.ps1`

These wrappers simplify common run patterns for demos and interviews.
