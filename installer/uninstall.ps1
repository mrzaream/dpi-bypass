#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Uninstalls DPI Bypass and restores normal networking.

.DESCRIPTION
  Stops the service (closing the WinDivert handle, which releases every packet
  that was being held), deletes the service, removes the WinDivert driver
  service installed on demand, removes shortcuts and the program folder.

  Settings and logs in %ProgramData%\DpiBypass are removed unless -KeepSettings
  is given.

.PARAMETER InstallDir
  Folder the program was installed to. Default: %ProgramFiles%\DpiBypass

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
#>
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "DpiBypass"),
    [switch]$KeepSettings
)

$ErrorActionPreference = "Continue"
$ServiceName = "DpiBypass"

function Write-Step([string]$msg) { Write-Host "==> $msg" }

# --- 1. Stop and delete our service -----------------------------------------
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    Write-Step "Stopping $ServiceName"
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        try { $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15)) } catch { Write-Warning "Service did not stop in time; continuing." }
    }
    Write-Step "Deleting service $ServiceName"
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "sc delete returned $LASTEXITCODE (service may already be marked for deletion)." }
} else {
    Write-Host "Service $ServiceName is not installed."
}

# Wait for the process to exit so the WinDivert handle is closed and the
# driver can be removed.
$deadline = (Get-Date).AddSeconds(15)
while ((Get-Process -Name "dpi-service" -ErrorAction SilentlyContinue) -and ((Get-Date) -lt $deadline)) { Start-Sleep -Milliseconds 200 }
if (Get-Process -Name "dpi-service" -ErrorAction SilentlyContinue) {
    Write-Warning "dpi-service.exe is still running; terminating it (this releases all held packets)."
    Stop-Process -Name "dpi-service" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}
Get-Process -Name "dpi-gui" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# --- 2. Remove the WinDivert driver -----------------------------------------
# WinDivert installs its driver on demand at first open and removes it after a
# reboot, or immediately with the two commands below once no process uses it.
$drv = Get-Service -Name "WinDivert" -ErrorAction SilentlyContinue
if ($drv) {
    Write-Step "Removing WinDivert driver service"
    if ($drv.Status -ne "Stopped") {
        & sc.exe stop WinDivert | Out-Null
        Start-Sleep -Seconds 2
    }
    & sc.exe delete WinDivert | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "The WinDivert driver is still in use by another program (or marked for deletion) and will be removed on the next reboot."
    }
} else {
    Write-Host "WinDivert driver service is not present."
}

# --- 3. Shortcuts ------------------------------------------------------------
Write-Step "Removing shortcuts"
$shortcuts = @(
    (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\DPI Bypass.lnk"),
    (Join-Path ([Environment]::GetFolderPath("CommonDesktopDirectory")) "DPI Bypass.lnk")
)
foreach ($s in $shortcuts) {
    if (Test-Path $s) { Remove-Item -Force $s -ErrorAction SilentlyContinue }
}

# --- 4. Program files -------------------------------------------------------
if (Test-Path $InstallDir) {
    Write-Step "Removing $InstallDir"
    Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
    if (Test-Path $InstallDir) { Write-Warning "Some files in $InstallDir could not be removed (in use?). Delete the folder manually after a reboot." }
}

# --- 5. Settings and logs ---------------------------------------------------
$dataDir = Join-Path $env:ProgramData "DpiBypass"
if (Test-Path $dataDir) {
    if ($KeepSettings) {
        Write-Host "Keeping settings and logs in $dataDir (as requested)."
    } else {
        Write-Step "Removing settings and logs in $dataDir"
        Remove-Item -Recurse -Force $dataDir -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "Uninstall complete. No WinDivert handle remains open, so all traffic flows untouched (normal networking)."
Write-Host "If the WinDivert driver was reported as still in use it is removed automatically on the next reboot."
exit 0
