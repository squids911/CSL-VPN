<#
.SYNOPSIS
    Сборка установщика CSL-VPN Client для Windows 10 / 11 / Server 2016+.

.DESCRIPTION
    Требования на сборочной машине:
      * Python 3.11+ (x64) и pip;
      * Inno Setup 6 (опционально, для «однофайлового» Setup.exe);
      * интернет для загрузки WireGuard for Windows (MSI).

    На выходе:
      packaging/windows/dist/CSL-VPN-Setup-<ver>.exe   (Inno Setup, если установлен)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build-client-windows.ps1 -Version 0.1.0
#>
param(
    # Пусто — версия берётся из кода клиента (единый источник правды).
    [string]$Version = "",
    [string]$ServerUrl = "https://v.csl.by",
    # Интерпретатор для PyInstaller («python» в PATH; в Wine — путь к python.exe).
    [string]$Python = "python",
    [switch]$SkipDeps,
    [switch]$RequireDeps,
    [switch]$CheckDepsOnly
)

$ErrorActionPreference = "Stop"

if (-not $Version) {
    # Скрипт работает и из временной копии (smoke-windows-deps): ищем
    # bump-version.py рядом, на уровень выше и в корне репозитория.
    # $env:GITHUB_WORKSPACE может быть не задан — Join-Path с $null падает.
    $roots = @($PSScriptRoot, (Split-Path $PSScriptRoot -Parent))
    if ($env:GITHUB_WORKSPACE) { $roots += $env:GITHUB_WORKSPACE }
    $bump = @((Join-Path $PSScriptRoot "bump-version.py")) +
        @($roots | ForEach-Object { Join-Path $_ "scripts/bump-version.py" }) |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($bump) {
        # Интерпретатор на разных машинах называется по-разному; ошибка запуска
        # не должна валить скрипт — просто переходим к резервному источнику.
        foreach ($py in @('python', 'python3', 'py')) {
            try {
                $printed = & $py $bump --print 2>$null
                if ($LASTEXITCODE -eq 0 -and $printed) {
                    $Version = ([string]($printed | Select-Object -First 1)).Trim()
                    if ($Version) { break }
                }
            } catch { }
        }
    }
    if (-not $Version) {
        # Последний резерв: читаем CLIENT_VERSION прямо из кода клиента.
        $settings = @(
            $roots | ForEach-Object { Join-Path $_ "client/cslvpn_client/settings.py" }
        ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($settings) {
            $match = Select-String -LiteralPath $settings -Pattern 'CLIENT_VERSION\s*=\s*"(\d+\.\d+\.\d+)"'
            if ($match) { $Version = $match.Matches[0].Groups[1].Value }
        }
    }
    if (-not $Version) {
        # Усечённые копии могут не иметь кода клиента вовсе.
        $Version = "0.0.0"
        Write-Warning "Версия не найдена — используется $Version (только для проверок)"
    }
}
Write-Host "[cslvpn] Версия: $Version"

# --- Wine на Linux: пути и наличие Python ----------------------------------
# Сборка под Wine — запасной путь, когда нет Windows (docs/build-server.md).
# Проверяем заранее: иначе PyInstaller «падает» невнятной ошибкой о python.exe.
$underWine = $false
try { $underWine = ([string]$env:WINEPREFIX).Length -gt 0 } catch { $underWine = $false }
if ($underWine -or $Python -ne "python") {
    $pyCheck = Invoke-Native @($Python, "-c", "import sys; print(sys.platform)")
    if ($pyCheck -ne 0) { throw "Python недоступен: $Python (сборка под Wine требует python.exe из префикса)" }
}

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
    $rc = Invoke-Native @($Python, "-m", "pip", "install", "--upgrade", "pip", "pyinstaller", "PySide6-Essentials")
    if ($rc -ne 0) { throw "pip install pyinstaller завершился с ошибкой ($rc)" }

}

# Проверять и загруженные, и кэшированные файлы перед включением в Setup.
# Для выпуска отсутствие компонента — ошибка; локальная сборка может быть неполной.
if (-not (Test-Path -LiteralPath $depsFile)) { throw "Нет описания зависимостей" }
$deps = Get-Content -LiteralPath $depsFile -Raw | ConvertFrom-Json
$names = @($deps.dependencies.PSObject.Properties.Name)
if ($names.Count -ne 1 -or 'WireGuard' -notin $names) {
    throw "Неверный состав зависимостей"
}
$redist = Join-Path $pkg "redist"
New-Item -ItemType Directory -Force -Path $redist | Out-Null
foreach ($dep in $deps.dependencies.PSObject.Properties) {
    $name = $dep.Name
    $info = $dep.Value
    if ($info.sha256 -notmatch '^[a-f0-9]{64}$' -or $info.file -notmatch '^[A-Za-z0-9_.-]+$') {
        throw "Неверное описание зависимости: $name"
    }
    $target = Join-Path $redist $info.file
    if (-not (Test-Path -LiteralPath $target) -and -not $SkipDeps) {
        $temporary = "$target.download-$([guid]::NewGuid().ToString('N'))"
        Write-Host "[cslvpn] Загрузка $name ($($info.file))"
        try {
            try {
                Invoke-WebRequest -Uri $info.url -OutFile $temporary -UseBasicParsing
            } catch {
                # Под Wine/WinHTTP загрузка часто невозможна — берём curl, если он есть.
                $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
                if (-not $curl) { $curl = Get-Command curl -ErrorAction SilentlyContinue }
                if (-not $curl) { throw }
                & $curl.Source -fsSL $info.url -o $temporary
                if ($LASTEXITCODE -ne 0) { throw "curl exited $LASTEXITCODE" }
            }
            if ((Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash -ne $info.sha256) {
                throw "SHA-256 mismatch"
            }
            Move-Item -LiteralPath $temporary -Destination $target
        } catch {
            if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
            if ($RequireDeps) { throw "Не удалось получить проверенный компонент: $name" }
            Write-Warning "Не удалось получить проверенный компонент: $name"
        }
    }
    if (Test-Path -LiteralPath $target) {
        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $info.sha256) {
            throw "SHA-256 проверка компонента не пройдена: $name"
        }
    } elseif ($RequireDeps) {
        throw "Обязательный компонент отсутствует: $name"
    }
}
if ($CheckDepsOnly) { exit 0 }

# ---------------------------------------------------------------- PyInstaller
Write-Host "[cslvpn] Сборка exe (PyInstaller, --noconsole)"
Push-Location (Join-Path $root "client")
$pyiRc = Invoke-Native @($Python, "-m", "PyInstaller", "--noconfirm", "--clean",
    "--onefile", "--windowed", "--name", "CSL-VPN",
    "--icon", (Join-Path $pkg "assets\cslvpn.ico"),
    "--add-data", "cslvpn_client;cslvpn_client", "--noupx",
    (Join-Path $pkg "launcher.py"))
Pop-Location
if ($pyiRc -ne 0) { throw "PyInstaller завершился с ошибкой ($pyiRc)" }

$exe = Join-Path (Join-Path $root "client") "dist\CSL-VPN.exe"
Copy-Item $exe (Join-Path $pkg "CSL-VPN.exe") -Force

# ---------------------------------------------------------------- Service host (experimental, CI only)
# Служба собирается ТОЛЬКО в режиме --onedir.
# --onefile у PyInstaller запускает дочерний процесс (bootloader распаковывается
# и перезапускает себя), а Диспетчер служб требует, чтобы подключился именно
# запущенный процесс. Иначе SCM пишет события 7039/7023 и служба падает на старте.
Write-Host "[cslvpn] Сборка служебного host (--onedir, без дочернего процесса)"
Push-Location (Join-Path $root "client")
$svcRc = Invoke-Native @($Python, "-m", "PyInstaller", "--noconfirm", "--clean",
    "--onedir", "--windowed", "--name", "CSL-VPN-Service",
    "--paths", (Join-Path $root "client"), "--noupx",
    (Join-Path $pkg "service_launcher.py"))
Pop-Location
if ($svcRc -ne 0) { throw "Service host build failed ($svcRc)" }
$svcOut = Join-Path $root "client\dist\CSL-VPN-Service"
$svcExe = Join-Path $svcOut "CSL-VPN-Service.exe"
if (-not (Test-Path $svcExe)) { throw "Service host exe not found: $svcExe" }
# Один каталог CSL-VPN-Service (exe + зависимости) — Installer кладёт его в {app}.
$pkgSvc = Join-Path $pkg "CSL-VPN-Service"
if (Test-Path $pkgSvc) { Remove-Item -Recurse -Force $pkgSvc }
Copy-Item -Recurse -Force $svcOut $pkgSvc
Write-Host ("[cslvpn] Служба: {0} файлов в {1}" -f (Get-ChildItem -Recurse -File $pkgSvc).Count, $pkgSvc)
# Helper для проверок ДО изменения файлов (PrepareToInstall). Это onefile — но
# службой он не регистрируется, поэтому ограничение SCM (см. выше) не действует.
Write-Host "[cslvpn] Сборка helper для проверок Setup"
Push-Location (Join-Path $root "client")
$helperRc = Invoke-Native @($Python, "-m", "PyInstaller", "--noconfirm", "--clean",
    "--onefile", "--windowed", "--name", "CSL-VPN-SetupHelper",
    "--paths", (Join-Path $root "client"), "--noupx",
    (Join-Path $pkg "service_launcher.py"))
Pop-Location
if ($helperRc -ne 0) { throw "Setup helper build failed ($helperRc)" }
Copy-Item (Join-Path $root "client\dist\CSL-VPN-SetupHelper.exe") (Join-Path $pkg "CSL-VPN-SetupHelper.exe") -Force

$hasWg = Test-Path (Join-Path $pkg "redist\wireguard-amd64.msi")
Write-Host ("[cslvpn] Компоненты Setup: WireGuard={0}" -f $hasWg)

# ---------------------------------------------------------------- Inno Setup (опционально)
# ISCC.exe лежит либо в Program Files (x86) (обычная установка), либо в
# "Common Files" (так ставит choco innosetup) — проверяем оба места и PATH.
$isccCandidates = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
    "${env:CommonProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:CommonProgramFiles}\Inno Setup 6\ISCC.exe",
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    # Wine: Inno Setup поставлен в префикс (docs/build-server.md)
    "C:\Inno\ISCC.exe"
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
    Write-Host "[cslvpn] Inno Setup не найден — Setup.exe не собираю (останется портативный exe)" -ForegroundColor Yellow
    Write-Host "         choco install innosetup"
}

Write-Host "[cslvpn] Готово: $dist" -ForegroundColor Green
Write-Host "  Единственный протокол: WireGuard (MSI входит в Setup)"
Write-Host "  WireGuard: нужен wireguard-amd64.msi (кнопка «Установить» в клиенте или redist)"
Write-Host "  Других протоколов нет: L2TP/SSTP/OpenVPN/SoftEther удалены из продукта"
Get-ChildItem $dist | Format-Table Name, Length

# Защита от регресса: однофайловый служебный exe ломает SCM (события 7039/7023).
Write-Host "[cslvpn] Проверка, что служба собрана в режиме onedir"
$svcManifest = Join-Path $pkg "CSL-VPN-Service\CSL-VPN-Service.exe"
$svcFiles = @(Get-ChildItem -Recurse -File (Join-Path $pkg "CSL-VPN-Service") -ErrorAction SilentlyContinue)
if ($svcFiles.Count -lt 5) { throw "Service host looks like onefile build (files: $($svcFiles.Count))" }
