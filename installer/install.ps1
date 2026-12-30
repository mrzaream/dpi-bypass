#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs DPI Bypass: copies the files, verifies WinDivert, registers the
  privileged service and starts it.

.DESCRIPTION
  Can be run either from the assembled package folder (where the executables
  sit next to this script, e.g. after extracting DpiBypass-0.2.0-win64.zip) or
  from the repository's installer\ folder (payload is taken from ..\dist).

.PARAMETER InstallDir
  Target folder. Default: %ProgramFiles%\DpiBypass

.PARAMETER StartWithWindows
  Register the service with automatic start instead of demand start.

.PARAMETER NoStart
  Register the service but do not start it now.

.PARAMETER NoShortcut
  Do not create the Start Menu / Desktop shortcut for the GUI.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1
#>
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "DpiBypass"),
    [switch]$StartWithWindows,
    [switch]$NoStart,
    [switch]$NoShortcut
)

$ErrorActionPreference = "Stop"
$ServiceName = "DpiBypass"
$DisplayName = "DpiBypass (DPI bypass engine)"
$ExpectedDll = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"
$ExpectedSys = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"

function Write-Step([string]$msg) { Write-Host "==> $msg" }
function Fail([string]$msg) { Write-Host "ERROR: $msg" -ForegroundColor Red; exit 1 }
function Get-Sha256([string]$path) { (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant() }

# --- 1. Locate the payload ---------------------------------------------------
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$candidates = @($scriptDir, (Join-Path (Split-Path -Parent $scriptDir) "dist"))
$payload = $null
foreach ($c in $candidates) {
    if ((Test-Path (Join-Path $c "dpi-service.exe")) -and (Test-Path (Join-Path $c "dpi-gui.exe")) -and (Test-Path (Join-Path $c "WinDivert.dll")) -and (Test-Path (Join-Path $c "WinDivert64.sys"))) {
        $payload = $c
        break
    }
}
if (-not $payload) {
    Fail "Could not find dpi-service.exe, dpi-gui.exe, WinDivert.dll and WinDivert64.sys next to this script or in ..\dist. Build first with scripts\build.ps1."
}
Write-Host "Payload: $payload"

# --- 2. Integrity check of the WinDivert files ------------------------------
Write-Step "Verifying WinDivert files (SHA-256)"
$hDll = Get-Sha256 (Join-Path $payload "WinDivert.dll")
$hSys = Get-Sha256 (Join-Path $payload "WinDivert64.sys")
if ($hDll -ne $ExpectedDll) { Fail "WinDivert.dll has the wrong hash ($hDll). Refusing to install." }
if ($hSys -ne $ExpectedSys) { Fail "WinDivert64.sys has the wrong hash ($hSys). Refusing to install." }

# Check the driver's Authenticode signature as a second opinion.
$sig = Get-AuthenticodeSignature (Join-Path $payload "WinDivert64.sys")
if ($sig.Status -ne "Valid") {
    Write-Warning "WinDivert64.sys signature status is '$($sig.Status)' ($($sig.StatusMessage)). Hashes match the official release; continuing."
} else {
    Write-Host "    WinDivert64.sys signature: Valid ($($sig.SignerCertificate.Subject))"
}

# --- 3. Stop a previous installation ----------------------------------------
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Step "Stopping existing $ServiceName service"
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
    }
    # Wait for the process to exit so the binaries are unlocked.
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Process -Name "dpi-service" -ErrorAction SilentlyContinue) -and ((Get-Date) -lt $deadline)) { Start-Sleep -Milliseconds 200 }
    if (Get-Process -Name "dpi-service" -ErrorAction SilentlyContinue) { Fail "dpi-service.exe is still running; stop it first (services.msc)." }
    if (Get-Process -Name "dpi-gui" -ErrorAction SilentlyContinue) { Stop-Process -Name "dpi-gui" -Force -ErrorAction SilentlyContinue }
}

# --- 4. Copy files -----------------------------------------------------------
Write-Step "Installing to $InstallDir"
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$files = @("dpi-service.exe", "dpi-gui.exe", "WinDivert.dll", "WinDivert64.sys", "WinDivert-LICENSE.txt", "WinDivert-SHA256SUMS.txt", "README.md", "THIRD_PARTY_NOTICES.md", "install.ps1", "uninstall.ps1")
foreach ($f in $files) {
    $src = Join-Path $payload $f
    if (Test-Path $src) { Copy-Item $src (Join-Path $InstallDir $f) -Force }
    else { Write-Warning "optional file missing in payload: $f" }
}
# Re-verify what landed on disk.
if ((Get-Sha256 (Join-Path $InstallDir "WinDivert.dll")) -ne $ExpectedDll) { Fail "copy of WinDivert.dll is corrupt" }
if ((Get-Sha256 (Join-Path $InstallDir "WinDivert64.sys")) -ne $ExpectedSys) { Fail "copy of WinDivert64.sys is corrupt" }

# ProgramData is created by the service on first start; the data directory is
# ACL-restricted to SYSTEM, Administrators and read for the GUI's log view.

# --- 5. Register the service -------------------------------------------------
$binPath = "`"$InstallDir\dpi-service.exe`" run"
$startType = if ($StartWithWindows) { "auto" } else { "demand" }

if ($existing) {
    Write-Step "Updating existing service registration"
    & sc.exe config $ServiceName binPath= "`"$binPath`"" start= $startType DisplayName= "`"$DisplayName`"" | Out-Null
} else {
    Write-Step "Creating service $ServiceName ($startType)"
    & sc.exe create $ServiceName binPath= "`"$binPath`"" start= $startType DisplayName= "`"$DisplayName`"" | Out-Null
}
if ($LASTEXITCODE -ne 0) { Fail "sc.exe create/config failed with exit code $LASTEXITCODE" }
& sc.exe description $ServiceName "Local packet-level DPI bypass engine (uses WinDivert). Not a VPN: your IP address is not hidden." | Out-Null
# Restart on crash. A crash closes the WinDivert handle, so packets are
# released untouched; the service then tries to come back once a minute.
& sc.exe failure $ServiceName reset= 3600 actions= restart/5000/restart/10000/none | Out-Null

# --- 6. Optional shortcuts --------------------------------------------------
if (-not $NoShortcut) {
    Write-Step "Creating shortcuts for dpi-gui.exe"
    $shell = New-Object -ComObject WScript.Shell
    $targets = @(
        (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\DPI Bypass.lnk"),
        (Join-Path ([Environment]::GetFolderPath("CommonDesktopDirectory")) "DPI Bypass.lnk")
    )
    foreach ($lnkPath in $targets) {
        try {
            $lnk = $shell.CreateShortcut($lnkPath)
            $lnk.TargetPath = Join-Path $InstallDir "dpi-gui.exe"
            $lnk.WorkingDirectory = $InstallDir
            $lnk.Description = "DPI Bypass control panel"
            $lnk.Save()
        } catch {
            Write-Warning "could not create $lnkPath`: $_"
        }
    }
}

# --- 7. Start ---------------------------------------------------------------
if (-not $NoStart) {
    Write-Step "Starting $ServiceName"
    try {
        Start-Service -Name $ServiceName
    } catch {
        Fail "The service failed to start: $($_ | Out-String)`nCheck Event Viewer / run `"$InstallDir\dpi-service.exe`" verify and `"$InstallDir\dpi-service.exe`" console in an Administrator terminal."
    }
    Start-Sleep -Seconds 2
    $svc = Get-Service -Name $ServiceName
    if ($svc.Status -ne "Running") { Fail "Service state is $($svc.Status); expected Running." }
    Write-Host "    Service is running."
}

Write-Host ""
Write-Host "Installed. Open 'DPI Bypass' from the Start Menu or Desktop to control it."
Write-Host "Uninstall any time with: powershell -ExecutionPolicy Bypass -File `"$InstallDir\uninstall.ps1`" (copy kept in the package)"
Write-Host "NOTE: This tool does not hide your IP address or make you anonymous."
exit 0
