<#
.SYNOPSIS
    Сборка установщика CSL-VPN Client для Windows 10 / 11 / Server 2016+.

.DESCRIPTION
    Требования на сборочной машине:
      * Python 3.11+ (x64) и pip;
      * WiX Toolset v4 (dotnet tool install --global wix);
      * Inno Setup 6 (опционально, для «однофайлового» Setup.exe);
      * интернет для загрузки WireGuard for Windows (MSI) и SoftEther Client.

    На выходе:
      packaging/windows/dist/CSL-VPN-Client-<ver>-x64.msi
      packaging/windows/dist/CSL-VPN-Setup-<ver>.exe   (Inno Setup, если установлен)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build-client-windows.ps1 -Version 0.1.0
#>
param(
    [string]$Version = "0.1.0",
    [string]$ServerUrl = "https://v.csl.by",
    [switch]$SkipDeps
)

$ErrorActionPreference = "Stop"

# --- консоль в UTF-8 -------------------------------------------------------
# Windows PowerShell 5.1 декодирует вывод ssh.exe/scp.exe по кодовой странице
# консоли (cp866/cp1251), а сервер отдаёт UTF-8 — кириллица превращается в
# «╨Я╤А╨╛╨▓╨╡╤А╨║╨░». Переключаем консоль на UTF-8 (65001) и задаём кодировки
# вывода/ввода; в PowerShell 7 это no-op.
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    & cmd.exe /c chcp 65001 > $null
} catch { }
$root = Split-Path -Parent $PSScriptRoot
$pkg  = Join-Path $root "packaging\windows"
$dist = Join-Path $pkg "dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null

Write-Host "[cslvpn] Сборка клиента версии $Version" -ForegroundColor Cyan

# ---------------------------------------------------------------- зависимости
if (-not $SkipDeps) {
    Write-Host "[cslvpn] Установка PyInstaller"
    python -m pip install --upgrade pip pyinstaller | Out-Null

    $wgMsi = Join-Path $pkg "redist\wireguard-amd64.msi"
    if (-not (Test-Path $wgMsi)) {
        Write-Host "[cslvpn] Загрузка WireGuard for Windows"
        New-Item -ItemType Directory -Force -Path (Split-Path $wgMsi) | Out-Null
        Invoke-WebRequest -Uri "https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi" -OutFile $wgMsi
    }
    $seZip = Join-Path $pkg "redist\softether-client.zip"
    if (-not (Test-Path $seZip)) {
        Write-Host "[cslvpn] Загрузка SoftEther VPN Client"
        Invoke-WebRequest -Uri "https://www.softether-download.com/files/softether/v4.42-9798-rtm-2023.06.30-tree/Windows/SoftEther_VPN_Client/softether-vpnclient-v4.42-9798-rtm-2023.06.30-windows-x64_x86.zip" -OutFile $seZip
    }
}

# ---------------------------------------------------------------- PyInstaller
Write-Host "[cslvpn] Сборка exe (PyInstaller, --noconsole)"
Push-Location (Join-Path $root "client")
python -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name "CSL-VPN" `
    --icon (Join-Path $pkg "assets\cslvpn.ico") `
    --add-data "cslvpn_client;cslvpn_client" `
    --noupx `
    (Join-Path $pkg "launcher.py")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller завершился с ошибкой" }
Pop-Location

$exe = Join-Path (Join-Path $root "client") "dist\CSL-VPN.exe"
Copy-Item $exe (Join-Path $pkg "CSL-VPN.exe") -Force

# ---------------------------------------------------------------- WiX MSI
Write-Host "[cslvpn] Сборка MSI (WiX v4)"
$wxs = Join-Path $pkg "cslvpn-client.wxs"
wix build $wxs -d Version=$Version -d ServerUrl=$ServerUrl -o (Join-Path $dist "CSL-VPN-Client-$Version-x64.msi")
if ($LASTEXITCODE -ne 0) { throw "wix build завершился с ошибкой" }

# ---------------------------------------------------------------- Inno Setup (опционально)
$iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
if (Test-Path $iscc) {
    Write-Host "[cslvpn] Сборка Setup.exe (Inno Setup)"
    & $iscc "/DMyAppVersion=$Version" "/DServerUrl=$ServerUrl" (Join-Path $pkg "setup.iss")
}

Write-Host "[cslvpn] Готово: $dist" -ForegroundColor Green
Get-ChildItem $dist | Format-Table Name, Length
