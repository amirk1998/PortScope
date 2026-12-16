[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $projectRoot
try {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo was not found on PATH. Install Rust from https://rustup.rs/ and open a new terminal."
    }

    function Invoke-CheckedStep {
        param(
            [string]$Label,
            [scriptblock]$Command
        )

        Write-Host "==> $Label" -ForegroundColor Cyan
        & $Command
        if ($LASTEXITCODE -ne 0) {
            throw "Step failed with exit code ${LASTEXITCODE}: $Label"
        }
    }

    Invoke-CheckedStep "Checking formatting (cargo fmt --check)" {
        cargo fmt --all -- --check
    }
    Invoke-CheckedStep "Running lints (cargo clippy -D warnings)" {
        cargo clippy --all-targets --all-features -- -D warnings
    }
    Invoke-CheckedStep "Running tests (cargo test)" {
        cargo test
    }
    Invoke-CheckedStep "Building release binary (cargo build --release)" {
        cargo build --release
    }

    $exe = Join-Path $projectRoot "target\release\portscope.exe"
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "Release build finished but '$exe' was not found."
    }

    $item = Get-Item -LiteralPath $exe
    $version = (& $exe --version).Trim()
    Write-Host ""
    Write-Host "Build completed successfully." -ForegroundColor Green
    Write-Host "Version : $version"
    Write-Host "Binary  : $($item.FullName)"
    Write-Host ("Size    : {0:N0} bytes ({1:N2} MB)" -f $item.Length, ($item.Length / 1MB))
} finally {
    Pop-Location
}
