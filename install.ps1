#Requires -Version 5.1
$ErrorActionPreference = "Stop"

Write-Host "Installing Burrow VPN (Windows)..."

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Go = Get-Command go -ErrorAction SilentlyContinue
if (-not $Go) {
    Write-Error "Go is not installed or not in PATH. Install Go 1.23+ from https://go.dev/dl/"
}

$Version = "v1.0.0"
try {
    $Version = (& git describe --tags --always --dirty 2>$null)
    if (-not $Version) { $Version = "v1.0.0" }
} catch { $Version = "v1.0.0" }

$Commit = "unknown"
try {
    $Commit = (& git rev-parse --short HEAD 2>$null)
    if (-not $Commit) { $Commit = "unknown" }
} catch { $Commit = "unknown" }

$ServerLd = ""
if ($env:BURROW_SERVER -and $env:BURROW_RELAY) {
    $ServerLd = "-X main.DefaultControlServer=$($env:BURROW_SERVER) -X main.DefaultRelayURL=$($env:BURROW_RELAY)"
}

Write-Host "Building burrow.exe ($Version $Commit)..."
$env:GOOS = "windows"
& go build -ldflags "-X main.Version=$Version -X main.GitCommit=$Commit $ServerLd" -o burrow.exe ./cmd/burrow
if ($LASTEXITCODE -ne 0) {
    Write-Error "go build failed"
}

$Arch = "amd64"
if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
    $Arch = "arm64"
}

$WintunZip = Join-Path $Root "wintun.zip"
$WintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
Write-Host "Downloading Wintun ($Arch)..."
Invoke-WebRequest -Uri $WintunUrl -OutFile $WintunZip

$ExtractDir = Join-Path $Root "wintun-extract"
if (Test-Path $ExtractDir) {
    Remove-Item -Recurse -Force $ExtractDir
}
Expand-Archive -Path $WintunZip -DestinationPath $ExtractDir -Force

$DllSrc = Join-Path $ExtractDir "wintun\bin\$Arch\wintun.dll"
if (-not (Test-Path $DllSrc)) {
    Write-Error "wintun.dll not found in zip at $DllSrc"
}
Copy-Item $DllSrc (Join-Path $Root "wintun.dll") -Force

Remove-Item -Force $WintunZip
Remove-Item -Recurse -Force $ExtractDir

$ScaleHome = Join-Path $env:USERPROFILE ".burrow"
New-Item -ItemType Directory -Force -Path $ScaleHome | Out-Null

Write-Host ""
Write-Host "Burrow installed in $Root"
Write-Host "  burrow.exe"
Write-Host "  wintun.dll"
Write-Host ""
Write-Host "Next:"
Write-Host "  .\burrow.exe login"
Write-Host "  (then open an Administrator terminal) .\burrow.exe up"

# Desktop shortcut for the window
$Shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath("Desktop")) "Burrow.lnk"))
$Shortcut.TargetPath = (Resolve-Path .\burrow.exe).Path
$Shortcut.Arguments = "gui"
$Shortcut.WorkingDirectory = (Get-Location).Path
$Shortcut.WindowStyle = 7  # minimised console
$Shortcut.IconLocation = (Resolve-Path .\cmd\burrow\gui\burrow.ico).Path
$Shortcut.Save()
