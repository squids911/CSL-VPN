param(
    [string]$Bump = "",
    [switch]$Install,
    [switch]$Tag
)
$ErrorActionPreference = "Stop"
$root = (Split-Path -Parent $PSScriptRoot)
$verFile = Join-Path $root "src\cslvpn\version.py"

if ($Bump) {
    "VERSION = `"$Bump`"" | Out-File -FilePath $verFile -Encoding ascii -NoNewline
    Add-Content -Path $verFile -Value "`n"
    Write-Host "Bumped client version to $Bump" -ForegroundColor Cyan
}

& (Join-Path $PSScriptRoot "build-client-windows.ps1") -Root $root -Install:$Install

$ver = ((Get-Content $verFile -Raw) -replace '.*VERSION\s*=\s*"([^"]+)".*', '$1').Trim()
if ($Tag) {
    Push-Location $root
    git add -A
    git commit -m "release: client $ver" 2>&1 | Out-Host
    git tag "v$ver" 2>&1 | Out-Host
    git push 2>&1 | Out-Host
    git push --tags 2>&1 | Out-Host
    Pop-Location
    Write-Host "Tagged v$ver and pushed" -ForegroundColor Green
}
