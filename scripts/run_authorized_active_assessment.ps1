[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TargetUrl,
    [string]$NmapExe = "",
    [switch]$SaveArtifacts,
    [switch]$WebAppTest,
    [switch]$ScanDiscoveredHosts
)

$scriptPath = Join-Path $PSScriptRoot "..\blue_team_assessment.ps1"
if (-not (Test-Path $scriptPath)) { throw "Unable to find blue_team_assessment.ps1 at $scriptPath" }

$args = @(
    "-TargetUrl", $TargetUrl,
    "-CrossingLineMode",
    "-PathDiscoveryMode", "Standard"
)

if ($PSBoundParameters.ContainsKey("NmapExe") -and $NmapExe) {
    if (-not (Test-Path -LiteralPath $NmapExe) -and -not (Get-Command $NmapExe -ErrorAction SilentlyContinue)) {
        Write-Warning "NmapExe path/command '$NmapExe' was not found at wrapper startup. The main script will still attempt discovery."
    }
    $args += @("-NmapExe", $NmapExe)
}

if ($SaveArtifacts) { $args += "-SaveArtifacts" }
if ($WebAppTest) { $args += "-WebAppTest" }
if ($ScanDiscoveredHosts) { $args += "-ScanDiscoveredHosts" }

& $scriptPath @args
