#Requires -Version 5.1
<#
.SYNOPSIS
  Build DPI Bypass (service + GUI) and assemble a ready-to-install folder.

.DESCRIPTION
  Builds the Rust workspace for x86_64-pc-windows-msvc (or the target given),
  copies the executables, the hash-verified WinDivert files, the licenses and
  the installer scripts into dist\, verifies the WinDivert hashes and writes a
  zip archive next to dist\.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\build.ps1
#>
param(
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$OutDir = "",
    [switch]$SkipTests,
    [switch]$NoZip
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $OutDir) { $OutDir = Join-Path $root "dist" }

$expected = @{
    "WinDivert.dll"   = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"
    "WinDivert64.sys" = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"
}

function Get-Sha256([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
}

Write-Host "==> Checking bundled WinDivert files"
foreach ($name in $expected.Keys) {
    $src = Join-Path $root "vendor\windivert\x64\$name"
    if (-not (Test-Path $src)) { throw "missing $src" }
    $h = Get-Sha256 $src
    if ($h -ne $expected[$name]) { throw "WinDivert hash mismatch for $name`: expected $($expected[$name]), found $h" }
    Write-Host "    $name OK"
}

if (-not $SkipTests) {
    Write-Host "==> Running workspace tests (host)"
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "tests failed" }
}

Write-Host "==> Building release binaries for $Target"
cargo build --release --target $Target -p dpi-service -p dpi-gui
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$binDir = Join-Path $root "target\$Target\release"
$serviceExe = Join-Path $binDir "dpi-service.exe"
$guiExe = Join-Path $binDir "dpi-gui.exe"
foreach ($f in @($serviceExe, $guiExe)) {
    if (-not (Test-Path $f)) { throw "expected build output missing: $f" }
}

Write-Host "==> Assembling $OutDir"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null

Copy-Item $serviceExe $OutDir
Copy-Item $guiExe $OutDir
Copy-Item (Join-Path $root "vendor\windivert\x64\WinDivert.dll") $OutDir
Copy-Item (Join-Path $root "vendor\windivert\x64\WinDivert64.sys") $OutDir
Copy-Item (Join-Path $root "vendor\windivert\LICENSE") (Join-Path $OutDir "WinDivert-LICENSE.txt")
Copy-Item (Join-Path $root "vendor\windivert\SHA256SUMS") (Join-Path $OutDir "WinDivert-SHA256SUMS.txt")
Copy-Item (Join-Path $root "README.md") $OutDir
Copy-Item (Join-Path $root "THIRD_PARTY_NOTICES.md") $OutDir
Copy-Item (Join-Path $root "installer\install.ps1") $OutDir
Copy-Item (Join-Path $root "installer\uninstall.ps1") $OutDir

# Verify the copies that will ship.
foreach ($name in $expected.Keys) {
    $h = Get-Sha256 (Join-Path $OutDir $name)
    if ($h -ne $expected[$name]) { throw "copied $name hash mismatch" }
}

if (-not $NoZip) {
    $zip = Join-Path $root "DpiBypass-0.2.0-win64.zip"
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Compress-Archive -Path (Join-Path $OutDir "*") -DestinationPath $zip
    Write-Host "==> Package: $zip"
}

Write-Host ""
Write-Host "Done. To install, open an Administrator PowerShell in $OutDir and run:"
Write-Host "    powershell -ExecutionPolicy Bypass -File .\install.ps1"
