# Install rustyroute on Windows.
#
#   powershell -ExecutionPolicy Bypass -File install.ps1
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall

param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'

$Name = 'rustyroute'
$InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\rustyroute'
$Exe = Join-Path $InstallDir "$Name.exe"

# add or remove a folder in user PATH
function Set-UserPath([string]$Dir, [bool]$Add) {
    $current = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if ($current) {
        $parts = @($current.Split(';') | Where-Object { $_ -and ($_.TrimEnd('\') -ne $Dir.TrimEnd('\')) })
    }
    if ($Add) { $parts += $Dir }
    [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')
}

if ($Uninstall) {
    if (Test-Path $InstallDir) {
        Remove-Item -Recurse -Force $InstallDir
    }
    Set-UserPath $InstallDir $false
    Write-Host "removed $InstallDir"
    exit 0
}

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "cargo not found, install Rust first: https://rustup.rs"
    exit 1
}

Push-Location $PSScriptRoot
try {
    Write-Host 'building...'
    cargo build --release --locked
    if ($LASTEXITCODE -ne 0) { throw 'build failed' }
} finally {
    Pop-Location
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item (Join-Path $PSScriptRoot "target\release\$Name.exe") $Exe -Force
Set-UserPath $InstallDir $true

Write-Host "installed to $Exe"
Write-Host 'restart the terminal so PATH is updated'
