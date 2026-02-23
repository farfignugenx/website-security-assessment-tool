Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Utf8NoBomFile {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Content
    )

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

$insideGit = $false
try {
    $insideGit = (git rev-parse --is-inside-work-tree 2>$null) -eq 'true'
} catch {
    $insideGit = $false
}

if (-not $insideGit) {
    Write-Host '[Guard] Not inside a git repository. Initialize git first.'
    exit 1
}

$repoRoot = (git rev-parse --show-toplevel).Trim()
$hookDir = Join-Path $repoRoot '.git/hooks'
$guardScript = Join-Path $repoRoot 'scripts/prepublish-guard.ps1'

if (-not (Test-Path -LiteralPath $guardScript)) {
    Write-Host "[Guard] Missing guard script: $guardScript"
    exit 1
}
if (-not (Test-Path -LiteralPath $hookDir)) {
    New-Item -Path $hookDir -ItemType Directory -Force | Out-Null
}

$hookBody = @'
#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoProfile -ExecutionPolicy Bypass -File "$REPO_ROOT/scripts/prepublish-guard.ps1"
elif command -v powershell >/dev/null 2>&1; then
  powershell -NoProfile -ExecutionPolicy Bypass -File "$REPO_ROOT/scripts/prepublish-guard.ps1"
else
  echo "[Guard] PowerShell not found; cannot run prepublish guard."
  exit 1
fi
'@

# Normalize to LF and force a trailing newline to keep shell behavior predictable.
$hookBody = $hookBody -replace "`r`n", "`n"
if (-not $hookBody.EndsWith("`n")) {
    $hookBody += "`n"
}

$preCommit = Join-Path $hookDir 'pre-commit'
$prePush = Join-Path $hookDir 'pre-push'

Write-Utf8NoBomFile -Path $preCommit -Content $hookBody
Write-Utf8NoBomFile -Path $prePush -Content $hookBody

try {
    if (Get-Command chmod -ErrorAction SilentlyContinue) {
        & chmod +x $preCommit $prePush 2>$null | Out-Null
    }
} catch {
    # best effort on Windows
}

Write-Host '[Guard] Installed pre-commit and pre-push hooks.'
Write-Host '[Guard] Optional allowlist file: .guard-allowlist (regex lines, # for comments).'
