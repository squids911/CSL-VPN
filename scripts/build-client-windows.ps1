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
    [string]$Version = "0.2.0",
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
# Внешние команды (pip, pyinstaller, wix, ISCC) пишут прогресс в stderr; при
# $ErrorActionPreference = "Stop" PowerShell 5.1 делает из этого фатальную
# NativeCommandError. Запускаем через Invoke-Native и смотрим на код возврата.
function Invoke-Native([string[]]$argv) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $exe = $argv[0]
        $rest = @()
        if ($argv.Length -gt 1) { $rest = $argv[1..($argv.Length - 1)] }
        & $exe @rest 2>&1 | ForEach-Object { Write-Host "  $_" }
    } catch {
        Write-Host "  $_" -ForegroundColor DarkYellow
    } finally {
        $ErrorActionPreference = $prev
    }
    return $LASTEXITCODE
}

$root = Split-Path -Parent $PSScriptRoot
$depsFile = Join-Path $root "packaging\windows\deps.json"
$pkg  = Join-Path $root "packaging\windows"
$dist = Join-Path $pkg "dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null

Write-Host "[cslvpn] Сборка клиента версии $Version" -ForegroundColor Cyan

# ---------------------------------------------------------------- зависимости
if (-not $SkipDeps) {
    Write-Host "[cslvpn] Установка PyInstaller и PySide6 (GUI на Qt 6)"
    $rc = Invoke-Native @("python", "-m", "pip", "install", "--upgrade", "pip", "pyinstaller", "PySide6-Essentials")
    if ($rc -ne 0) { throw "pip install pyinstaller завершился с ошибкой ($rc)" }

    # Версии и ссылки — в packaging\windows\deps.json (один источник правды)
    if (-not (Test-Path $depsFile)) { throw "Нет $depsFile" }
    $deps = Get-Content $depsFile -Raw | ConvertFrom-Json
    $redist = Join-Path $pkg "redist"
    New-Item -ItemType Directory -Force -Path $redist | Out-Null
    foreach ($dep in $deps.dependencies.PSObject.Properties) {
        $name = $dep.Name
        $info = $dep.Value
        $target = Join-Path $redist $info.file
        if (Test-Path $target) { continue }
        Write-Host "[cslvpn] Загрузка $name ($($info.file))"
        try {
            Invoke-WebRequest -Uri $info.url -OutFile $target -UseBasicParsing
        } catch {
            Write-Host "[cslvpn] Не удалось скачать $name — клиент соберётся без него" -ForegroundColor Yellow
            Write-Host "         $($info.note)"
        }
    }
}

# ---------------------------------------------------------------- PyInstaller
Write-Host "[cslvpn] Сборка exe (PyInstaller, --noconsole)"
Push-Location (Join-Path $root "client")
$pyiRc = Invoke-Native @("python", "-m", "PyInstaller", "--noconfirm", "--clean",
    "--onefile", "--windowed", "--name", "CSL-VPN",
    "--icon", (Join-Path $pkg "assets\cslvpn.ico"),
    "--add-data", "cslvpn_client;cslvpn_client", "--noupx",
    (Join-Path $pkg "launcher.py"))
Pop-Location
if ($pyiRc -ne 0) { throw "PyInstaller завершился с ошибкой ($pyiRc)" }

$exe = Join-Path (Join-Path $root "client") "dist\CSL-VPN.exe"
Copy-Item $exe (Join-Path $pkg "CSL-VPN.exe") -Force

# ---------------------------------------------------------------- WiX MSI
# Состав MSI зависит от того, что реально скачалось в redist\: WiX не умеет
# пропускать отсутствующий Source, поэтому передаём флаги -d Has*=0/1.
$hasWg = Test-Path (Join-Path $pkg "redist\wireguard-amd64.msi")
$hasSe = Test-Path (Join-Path $pkg "redist\softether-vpnclient.exe")
Write-Host ("[cslvpn] Компоненты MSI: WireGuard={0}, SoftEther={1}" -f $hasWg, $hasSe)
$wix = Get-Command wix -ErrorAction SilentlyContinue
if ($wix) {
    Write-Host "[cslvpn] Сборка MSI (WiX v4/v5)"
    $wxs = Join-Path $pkg "cslvpn-client.wxs"
    $msi = Join-Path $dist "CSL-VPN-Client-$Version-x64.msi"
    $wgFlag = if ($hasWg) { "1" } else { "0" }
    $seFlag = if ($hasSe) { "1" } else { "0" }
    # -bindpath обязателен: относительные Source="CSL-VPN.exe", "assets\...",
    # "redist\..." WiX ищет от текущего каталога, а не от .wxs — без этого
    # сборка падает с WIX0103 «Cannot find the File file».
    $wixRc = Invoke-Native @("wix", "build", $wxs,
        "-d", "Version=$Version", "-d", "ServerUrl=$ServerUrl",
        "-d", "HasWireGuard=$wgFlag", "-d", "HasSoftEther=$seFlag",
        "-bindpath", $pkg, "-o", $msi)
    if ($wixRc -ne 0) { throw "wix build завершился с ошибкой ($wixRc)" }
    if (-not (Test-Path $msi)) { throw "wix build не создал $msi" }
} else {
    Write-Host "[cslvpn] WiX не найден — MSI не собираю (Setup.exe сделает Inno Setup)" -ForegroundColor Yellow
    Write-Host "         dotnet tool install --global wix"
}

# ---------------------------------------------------------------- Inno Setup (опционально)
# ISCC.exe лежит либо в Program Files (x86) (обычная установка), либо в
# "Common Files" (так ставит choco innosetup) — проверяем оба места и PATH.
$isccCandidates = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
    "${env:CommonProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:CommonProgramFiles}\Inno Setup 6\ISCC.exe",
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
)
$iscc = $isccCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) {
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { $iscc = $cmd.Source }
}
if ($iscc) {
    Write-Host "[cslvpn] Сборка Setup.exe (Inno Setup): $iscc"
    $isccRc = Invoke-Native @($iscc, "/DMyAppVersion=$Version", "/DServerUrl=$ServerUrl", (Join-Path $pkg "setup.iss"))
    if ($isccRc -ne 0) { throw "ISCC завершился с ошибкой ($isccRc)" }
} else {
    Write-Host "[cslvpn] Inno Setup не найден — Setup.exe не собираю (останется MSI/портативный exe)" -ForegroundColor Yellow
    Write-Host "         choco install innosetup"
}

Write-Host "[cslvpn] Готово: $dist" -ForegroundColor Green
Write-Host "  Протоколы без зависимостей: L2TP/IPsec (нативный) — штатный стек Windows"
Write-Host "  WireGuard: нужен wireguard-amd64.msi (кнопка «Установить» в клиенте или redist)"
Write-Host "  SSTP/OpenVPN/SE-UDP: нужен SoftEther VPN Client (redist\softether-vpnclient.exe)"
Get-ChildItem $dist | Format-Table Name, Length
