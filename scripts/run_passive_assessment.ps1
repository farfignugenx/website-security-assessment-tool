[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TargetUrl,
    [switch]$SaveArtifacts
)

$scriptPath = Join-Path $PSScriptRoot "..\blue_team_assessment.ps1"
if (-not (Test-Path $scriptPath)) { throw "Unable to find blue_team_assessment.ps1 at $scriptPath" }

$args = @(
    "-TargetUrl", $TargetUrl,
    "-PassiveMode"
)
if ($SaveArtifacts) { $args += "-SaveArtifacts" }

& $scriptPath @args
