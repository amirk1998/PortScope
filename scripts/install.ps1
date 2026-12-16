[CmdletBinding()]
param(
    [string]$Source,
    [string]$Destination,
    [switch]$NoPathUpdate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($Source)) {
    $Source = Join-Path (Split-Path -Parent $PSScriptRoot) "target\release\portscope.exe"
}
if ([string]::IsNullOrWhiteSpace($Destination)) {
    $Destination = Join-Path $env:LOCALAPPDATA "Programs\portscope"
}

if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
    throw "portscope.exe was not found at '$Source'. Build it first with .\scripts\build.ps1."
}

$resolvedSource = (Resolve-Path -LiteralPath $Source).Path
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$Destination = (Resolve-Path -LiteralPath $Destination).Path
$target = Join-Path $Destination "portscope.exe"

if ([string]::Equals($resolvedSource, $target, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Host "portscope is already installed at $target"
} else {
    Copy-Item -LiteralPath $resolvedSource -Destination $target -Force
    Write-Host "Installed portscope to $target"
}

if (-not $NoPathUpdate) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($userPath)) {
        $entries = @($userPath.Split(';') | Where-Object { $_.Trim() -ne '' })
    }

    $normalizedDestination = $Destination.TrimEnd([char]'\', [char]'/')
    $alreadyPresent = @($entries | Where-Object {
        $_.Trim().TrimEnd([char]'\', [char]'/') -ieq $normalizedDestination
    }).Count -gt 0

    if ($alreadyPresent) {
        Write-Host "User PATH already contains $Destination"
    } else {
        $newEntries = @($entries) + @($Destination)
        [Environment]::SetEnvironmentVariable("Path", ($newEntries -join ';'), "User")
        Write-Host "Added $Destination to the user PATH."
    }
    Write-Host "Open a new terminal, then run: portscope --version"
} else {
    Write-Host "Skipped PATH update (-NoPathUpdate). Add $Destination to PATH manually if needed."
}

$version = (& $target --version).Trim()
if ($LASTEXITCODE -eq 0) {
    Write-Host "Verified: $version"
}
