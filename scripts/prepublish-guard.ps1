param(
    [switch]$VerboseOutput
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Info([string]$msg) { Write-Host "[Guard] $msg" }

$insideGit = $false
try {
    $insideGit = (git rev-parse --is-inside-work-tree 2>$null) -eq 'true'
} catch {
    $insideGit = $false
}

if (-not $insideGit) {
    Info "Not inside a git repository. Skipping guard."
    exit 0
}

$staged = @(
    git diff --cached --name-only --diff-filter=ACMR 2>$null |
        Where-Object { $_ -and $_.Trim().Length -gt 0 }
)

if ($staged.Count -eq 0) {
    if ($VerboseOutput) { Info "No staged files." }
    exit 0
}

$allowlistFile = '.guard-allowlist'
$allowRules = @()
if (Test-Path $allowlistFile) {
    $allowRules = @(
        Get-Content $allowlistFile |
            Where-Object { $_ -and -not $_.Trim().StartsWith('#') }
    )
}

function IsAllowlisted([string]$path, [string]$reason) {
    foreach ($rule in $allowRules) {
        try {
            if ($path -match $rule -or $reason -match $rule) { return $true }
        } catch {
            # ignore invalid allowlist regex line
        }
    }
    return $false
}

$violations = New-Object System.Collections.Generic.List[object]

$pathRules = @(
    @{ Regex = '(^|/)\.env$'; Reason = '.env files are blocked from git history.' },
    @{ Regex = '(^|/)\.env\.[^/]+$'; Reason = 'Environment secret files are blocked from git history.' },
    @{ Regex = '(^|/)id_rsa($|\.)'; Reason = 'Private key filename blocked.' },
    @{ Regex = '(^|/)id_ed25519($|\.)'; Reason = 'Private key filename blocked.' },
    @{ Regex = '\.(pem|p12|pfx|key)$'; Reason = 'Key/certificate private material blocked.' }
)

$contentRules = @(
    @{ Regex = '-----BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY-----'; Reason = 'Private key material detected.' },
    @{ Regex = 'AKIA[0-9A-Z]{16}'; Reason = 'AWS access key format detected.' },
    @{ Regex = 'ghp_[A-Za-z0-9]{36}'; Reason = 'GitHub token format detected.' },
    @{ Regex = 'AIza[0-9A-Za-z\-_]{35}'; Reason = 'Google API key format detected.' },
    @{ Regex = '(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["'']?[A-Za-z0-9_\-./+=]{16,}'; Reason = 'Likely secret assignment detected.' }
)

$placeholderRegex = '(?i)(example|placeholder|changeme|change_me|dummy|sample|your[_-]|test[_-]key|<redacted>)'

foreach ($file in $staged) {
    $norm = ($file -replace '\\','/')

    $isExampleEnv = ($norm -match '(^|/)\.env\.example$' -or $norm -match '(^|/)env\.example$')

    foreach ($rule in $pathRules) {
        if ($isExampleEnv -and $rule.Regex -match '\\.env') { continue }

        if ($norm -match $rule.Regex) {
            if (-not (IsAllowlisted $norm $rule.Reason)) {
                $violations.Add([pscustomobject]@{
                    File = $norm
                    Type = 'PathRule'
                    Reason = $rule.Reason
                })
            }
        }
    }

    $content = ''
    try {
        $content = git show --no-textconv -- ":$file" 2>$null | Out-String
    } catch {
        continue
    }

    if (-not $content) { continue }

    foreach ($rule in $contentRules) {
        $matched = $false
        foreach ($line in ($content -split "`n")) {
            if ($line -match $rule.Regex) {
                if ($line -match $placeholderRegex) { continue }
                $matched = $true
                break
            }
        }

        if ($matched -and -not (IsAllowlisted $norm $rule.Reason)) {
            $violations.Add([pscustomobject]@{
                File = $norm
                Type = 'ContentRule'
                Reason = $rule.Reason
            })
        }
    }
}

if ($violations.Count -gt 0) {
    Write-Host ''
    Write-Host '[BLOCKED] Potential secret/key exposure in staged content.' -ForegroundColor Red
    Write-Host 'Resolve the items below or add a precise regex exception to .guard-allowlist.'
    Write-Host ''

    $violations |
        Sort-Object File, Type, Reason -Unique |
        Format-Table -AutoSize

    Write-Host ''
    Write-Host 'Tip: unstage with `git restore --staged <file>` and move secrets to .env/local secret store.'
    exit 1
}

if ($VerboseOutput) {
    Info 'Guard check passed.'
}

exit 0
