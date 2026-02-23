[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot "sysmon_config.xml")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    Write-Error $Message
    exit 1
}

try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
} catch {
    $isAdmin = $false
}

if (-not $isAdmin) {
    Fail "Administrator privileges are required to install Sysmon. Re-run this script from an elevated PowerShell session."
}

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Fail "Sysmon configuration file not found: $ConfigPath"
}

$sysmonCmd = Get-Command Sysmon64.exe -ErrorAction SilentlyContinue
if (-not $sysmonCmd) {
    $sysmonCmd = Get-Command sysmon.exe -ErrorAction SilentlyContinue
}
if (-not $sysmonCmd) {
    Fail "Sysmon executable not found. Install Sysinternals first and ensure Sysmon is on PATH."
}

$sysmonExe = [string]$sysmonCmd.Source
Write-Host "Installing Sysmon service..." -ForegroundColor Yellow
Write-Host "  Executable: $sysmonExe" -ForegroundColor DarkGray
Write-Host "  Config:     $ConfigPath" -ForegroundColor DarkGray

& $sysmonExe -i $ConfigPath -accepteula
if ($LASTEXITCODE -ne 0) {
    Fail "Sysmon installation failed with exit code $LASTEXITCODE."
}

Write-Host "Sysmon installed successfully." -ForegroundColor Green
Write-Host "Logs: Event Viewer > Applications and Services Logs > Microsoft > Windows > Sysmon > Operational" -ForegroundColor White
