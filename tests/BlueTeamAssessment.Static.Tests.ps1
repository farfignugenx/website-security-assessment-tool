Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptPath = Join-Path $PSScriptRoot "..\blue_team_assessment.ps1"

Describe "Blue Team Assessment script static checks" {
    It "parses without syntax errors" {
        $tokens = $null
        $errs = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errs)
        if ($errs -and $errs.Count -gt 0) {
            $msg = ($errs | ForEach-Object { "{0}:{1} {2}" -f $_.Extent.StartLineNumber, $_.Extent.StartColumnNumber, $_.Message }) -join "; "
            throw "Parser errors detected: $msg"
        }
    }

    It "defines expected antifragile runtime and config parameters" {
        $content = Get-Content -Path $scriptPath -Raw
        foreach ($needle in @(
            "AssessmentMode",
            "PassiveMode",
            "CrossingLineMode",
            "NmapDiscoveryMaxMinutes",
            "NmapDetailMaxMinutes",
            "NmapUdpMaxMinutes",
            "NmapIPv6MaxMinutes",
            "NiktoMaxMinutes",
            "CustomerProfileFile",
            "PolicyFile",
            "FindingCatalogFile",
            "GenerateExecutiveBrief"
        )) {
            if ($content -notmatch [regex]::Escape($needle)) {
                throw "Missing expected parameter/token: $needle"
            }
        }
    }

    It "contains mode guardrails for passive and authorized-active operation" {
        $content = Get-Content -Path $scriptPath -Raw
        foreach ($needle in @(
            "Passive mode enabled: pentest-like modules are disabled by policy.",
            "AuthorizedActive mode: includes active security testing.",
            "Path discovery expansion skipped in Passive mode."
        )) {
            if ($content -notmatch [regex]::Escape($needle)) {
                throw "Missing expected mode guardrail marker: $needle"
            }
        }
    }

    It "emits machine-readable outputs and integrity manifest artifacts" {
        $content = Get-Content -Path $scriptPath -Raw
        foreach ($artifactName in @(
            "findings_summary.json",
            "findings.csv",
            "findings.sarif",
            "finding_diff.json",
            "artifact_manifest.json",
            "Executive_Brief.html"
        )) {
            if ($content -notmatch [regex]::Escape($artifactName)) {
                throw "Missing expected artifact output reference: $artifactName"
            }
        }
    }

    It "includes report sections for run diff and policy disposition transparency" {
        $content = Get-Content -Path $scriptPath -Raw
        foreach ($needle in @("run-diff","policy-dispositions","Accepted / Suppressed")) {
            if ($content -notmatch [regex]::Escape($needle)) {
                throw "Missing report section marker: $needle"
            }
        }
    }
}
