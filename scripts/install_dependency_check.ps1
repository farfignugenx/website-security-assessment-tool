# PowerShell Script to Download and Install OWASP Dependency-Check
# Usage: .\install_dependency_check.ps1

[CmdletBinding()]
param(
    [string]$Version = "12.1.0"
)

$ErrorActionPreference = "Stop"

$artifact = "dependency-check-$Version-release.zip"
$zipUrl = "https://github.com/jeremylong/DependencyCheck/releases/download/v$Version/$artifact"
$shaUrl = "$zipUrl.sha256"

$zipPath = Join-Path $PWD $artifact
$shaPath = "$zipPath.sha256"
$installRoot = Join-Path $PWD "dependency-check"
$expandedPath = Join-Path $PWD "dependency-check"

Write-Host "Downloading OWASP Dependency-Check v$Version..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath
Invoke-WebRequest -Uri $shaUrl -OutFile $shaPath

Write-Host "Validating SHA-256 checksum..." -ForegroundColor Yellow
$expectedHash = (
    (Get-Content -Path $shaPath -Raw).Trim() -split '\s+'
) | Select-Object -First 1
$actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()

if (-not $expectedHash) {
    throw "Could not parse expected checksum from $shaPath"
}
if ($actualHash -ne $expectedHash.ToLowerInvariant()) {
    throw "Checksum verification failed. Expected $expectedHash but calculated $actualHash."
}
Write-Host "Checksum verified." -ForegroundColor Green

if (Test-Path $expandedPath) {
    Remove-Item -Path $expandedPath -Recurse -Force
}

Write-Host "Extracting archive..." -ForegroundColor Yellow
Expand-Archive -Path $zipPath -DestinationPath $PWD -Force

if (-not (Test-Path $installRoot)) {
    throw "Expected install directory '$installRoot' was not created."
}

Remove-Item -Path $zipPath -Force
Remove-Item -Path $shaPath -Force

$env:PATH += ";$installRoot\bin"

Write-Host "Installation complete." -ForegroundColor Green
Write-Host "Run: dependency-check.bat --help" -ForegroundColor White
Write-Host "Prerequisite: Java (JRE/JDK 11+)." -ForegroundColor White
