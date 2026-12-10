#Requires -Version 5.1
# Installs Burrow from this folder into Program Files. -Uninstall removes it.
param([switch]$Uninstall)
$ErrorActionPreference = "Stop"
# Keep the window open if something fails, so the message can be read.
trap { Write-Host "Failed: $_" -ForegroundColor Red; Read-Host "Press Enter to close"; exit 1 }

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Uninstall) { $argList += '-Uninstall' }
    Start-Process powershell -Verb RunAs -Wait -ArgumentList $argList
    return
}

$Dir = Join-Path $env:ProgramFiles "Burrow"
$Links = @(
    (Join-Path ([Environment]::GetFolderPath("CommonPrograms")) "Burrow.lnk"),
    (Join-Path ([Environment]::GetFolderPath("CommonDesktopDirectory")) "Burrow.lnk")
)

# Disconnect and close a running copy so its files can be replaced.
if (Test-Path "$Dir\burrow.exe") { try { & "$Dir\burrow.exe" down 2>&1 | Out-Null } catch {} }
Get-Process burrow, burrow-gui -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 700

if ($Uninstall) {
    $Links | ForEach-Object { Remove-Item $_ -Force -ErrorAction SilentlyContinue }
    Remove-Item $Dir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Burrow removed. Your login and keys remain in %USERPROFILE%\.burrow."
    Start-Sleep -Seconds 3
    return
}

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
foreach ($f in "burrow.exe", "burrow-gui.exe", "wintun.dll", "burrow.ico", "install-burrow.ps1", "Uninstall Burrow.cmd") {
    Copy-Item (Join-Path $PSScriptRoot $f) (Join-Path $Dir $f) -Force
    Unblock-File (Join-Path $Dir $f)
}

$shell = New-Object -ComObject WScript.Shell
foreach ($path in $Links) {
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = "$Dir\burrow-gui.exe"
    $link.WorkingDirectory = $Dir
    $link.IconLocation = "$Dir\burrow.ico"
    $link.Description = "Burrow VPN"
    $link.Save()
}

Write-Host ""
Write-Host "Burrow is installed. Open it from the Start menu or the desktop."
Start-Sleep -Seconds 3
