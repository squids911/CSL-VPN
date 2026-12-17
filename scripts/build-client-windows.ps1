param(
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [switch]$Install,
    [switch]$Sign
)
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path $Root).Path
$verFile = Join-Path $Root "src\cslvpn\version.py"
if (-not (Test-Path $verFile)) { throw "version.py not found: $verFile" }
$ver = ((Get-Content $verFile -Raw) -replace '.*VERSION\s*=\s*"([^"]+)".*', '$1').Trim()
if (-not $ver) { throw "cannot read VERSION from $verFile" }
Write-Host "CSL-VPN Client version: $ver" -ForegroundColor Cyan

Push-Location $Root
$env:PYTHONPATH = Join-Path $Root "src"

Write-Host "=== PyInstaller Service ===" -ForegroundColor Cyan
python -m PyInstaller --noconfirm --clean --onefile --windowed --noupx `
    --name CSL-VPN-Service --paths "$Root\src" `
    "$Root\packaging\windows\launcher_service.py"
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "Service build failed" }
Copy-Item "$Root\dist\CSL-VPN-Service.exe" "$Root\packaging\windows\CSL-VPN-Service.exe" -Force

Write-Host "=== PyInstaller GUI ===" -ForegroundColor Cyan
python -m PyInstaller --noconfirm --clean --onefile --windowed --noupx `
    --name CSL-VPN --paths "$Root\src" `
    "$Root\packaging\windows\launcher_gui.py"
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "GUI build failed" }
Copy-Item "$Root\dist\CSL-VPN.exe" "$Root\packaging\windows\CSL-VPN.exe" -Force
Pop-Location

if ($Sign) {
    $signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
    if (-not $signtool) { Write-Host "signtool not found; skip" -ForegroundColor Yellow }
    else {
        $pfx = $env:CSLVPN_CERT_PFX
        $pwd = $env:CSLVPN_CERT_PASS
        if ($pfx -and $pwd) {
            foreach ($f in @("$Root\packaging\windows\CSL-VPN.exe","$Root\packaging\windows\CSL-VPN-Service.exe")) {
                & $signtool sign /f $pfx /p $pwd /tr http://timestamp.digicert.com /td sha256 /fd sha256 $f
            }
        } else {
            Write-Host "CSLVPN_CERT_PFX/PASS not set; skip signing" -ForegroundColor Yellow
        }
    }
}

$isccCandidates = @(
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    $iscc = Get-ChildItem "C:\" -Recurse -Filter "ISCC.exe" -ErrorAction SilentlyContinue |
            Select-Object -First 1 -ExpandProperty FullName
}
if (-not $iscc) { throw "ISCC.exe not found" }

Write-Host "=== Inno Setup ===" -ForegroundColor Cyan
& $iscc "/DMyAppVersion=$ver" "$Root\installer\setup.iss"
if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }

$setup = Join-Path $Root "dist\CSL-VPN-Setup-$ver.exe"
if (-not (Test-Path $setup)) { throw "Setup not produced: $setup" }
Write-Host "Built: $setup" -ForegroundColor Green
Get-Item $setup | Select-Object FullName, Length, LastWriteTime

if ($Install) {
    Write-Host "=== Installing silently ===" -ForegroundColor Cyan
    Stop-Service CslVpnClient -Force -ErrorAction SilentlyContinue
    Get-Process -Name CSL-VPN, CSL-VPN-Service -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Process $setup -ArgumentList "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART" -Wait
    Start-Sleep -Seconds 15
    Get-Service CslVpnClient | Select-Object Name, Status
    Invoke-RestMethod http://127.0.0.1:18080/api/v1/status -TimeoutSec 5 | ConvertTo-Json -Depth 3
}
