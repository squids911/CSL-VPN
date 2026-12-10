#requires -Version 5.1
<#
    CSL-VPN — диагностика установки на Windows.

    Отвечает на вопрос «почему Setup.exe не смог поставить службу» и, где это
    безопасно, сразу снимает помеху. Ничего не удаляет без -Fix.

    Запуск от администратора:
      powershell -ExecutionPolicy Bypass -File .\Diagnose-CslVpn.ps1
      powershell -ExecutionPolicy Bypass -File .\Diagnose-CslVpn.ps1 -Fix

    Что проверяется:
      1. нет ли запущенных процессов CSL-VPN (установщик отказывается ставить
         службу, если клиент работает);
      2. состояние службы CslVpnClient и её регистрация (путь, учётная запись);
      3. файлы установки в Program Files\CSL-VPN и права на каталог;
      4. хвосты прошлых установок, в том числе записи в «Анализе совместимости»
         (AppCompatCache) от старых скриптов вида Setup-CslVpn-*.ps1;
      5. журнал установки %ProgramData%\CSL-VPN\setup.log (пишет Setup.exe);
      6. журнал службы и последние события SCM;
      7. доступность панели https://v.csl.by и наличие WireGuard.

    С ключом -Fix дополнительно:
      • останавливает и удаляет службу CslVpnClient, если её файл отсутствует
        или она создана другой установкой (например, осталась от прошлой сборки);
      • чистит записи AppCompatCache, указывающие на Setup-CslVpn-*.ps1;
      • снимает туннели WireGuard CSL-VPN (cslvpn-*) — их пересоздаст клиент.

    Ключи:
      -Server https://v.csl.by   адрес панели для проверки доступности
      -Fix                       выполнить безопасные исправления
#>
[CmdletBinding()]
param(
    [string]$Server = 'https://v.csl.by',
    [switch]$Fix
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }

$ServiceName = 'CslVpnClient'
$AppDir      = Join-Path ${env:ProgramFiles} 'CSL-VPN'
$ServiceExe  = Join-Path $AppDir 'CSL-VPN-Service\CSL-VPN-Service.exe'
$ClientExe   = Join-Path $AppDir 'CSL-VPN.exe'
$SetupLog    = Join-Path $env:ProgramData 'CSL-VPN\setup.log'
$WgExe       = Join-Path ${env:ProgramFiles} 'WireGuard\wireguard.exe'

function Head([string]$text) { Write-Host ''; Write-Host ('=== ' + $text) -ForegroundColor Cyan }
function Ok([string]$text)   { Write-Host ('  [ok]   ' + $text) -ForegroundColor Green }
function Warn([string]$text) { Write-Host ('  [!]    ' + $text) -ForegroundColor Yellow }
function Bad([string]$text)  { Write-Host ('  [стоп] ' + $text) -ForegroundColor Red }
function Info([string]$text) { Write-Host ('         ' + $text) }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) { Bad 'запустите от имени администратора'; exit 1 }
Write-Host ('CSL-VPN: диагностика установки, ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host ('Компьютер: ' + $env:COMPUTERNAME + ' · ' + [Environment]::OSVersion.VersionString)

$problems = @()

# --------------------------------------------------------------------------- #
Head '1. Процессы клиента'
$procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessName -match '^(csl-vpn|cslvpn.*)$' })
if ($procs.Count -eq 0) {
    Ok 'процессов CSL-VPN нет'
} else {
    foreach ($p in $procs) {
        Warn ("запущен " + $p.ProcessName + " (pid " + $p.Id + ") · " + $p.Path)
    }
    $problems += 'закрыт ли клиент перед установкой'
    if ($Fix) {
        foreach ($p in $procs) { try { Stop-Process -Id $p.Id -Force -ErrorAction Stop; Ok ('остановлен ' + $p.ProcessName) } catch { Bad ('не удалось остановить ' + $p.ProcessName) } }
    }
}

# --------------------------------------------------------------------------- #
Head '2. Служба CSL-VPN'
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $svc) {
    Ok 'служба не зарегистрирована (это нормально до установки)'
} else {
    Info ('состояние: ' + $svc.Status + ' · запуск: ' + $svc.StartType)
    $wmi = Get-CimInstance Win32_Service -Filter ("Name='" + $ServiceName + "'") -ErrorAction SilentlyContinue
    if ($wmi) {
        Info ('путь     : ' + $wmi.PathName)
        Info ('учётка   : ' + $wmi.StartName)
        $expected = '"' + $ServiceExe + '" --experimental-multiprotocol'
        $owned = ($wmi.PathName -eq $expected) -and ($wmi.StartName -match 'LocalSystem')
        if ($owned) {
            Ok 'регистрация принадлежит этой установке'
        } else {
            Warn 'служба создана не этой установкой (другой путь или учётка)'
            $problems += 'служба ' + $ServiceName + ' от прошлой установки'
            if ($Fix) {
                & sc.exe stop $ServiceName | Out-Null
                Start-Sleep -Seconds 2
                $del = & sc.exe delete $ServiceName 2>&1
                if ($LASTEXITCODE -eq 0) { Ok 'служба удалена — Setup.exe создаст её заново' }
                else { Bad ('не удалось удалить службу: ' + $del) }
            }
        }
        if (Test-Path -LiteralPath $ServiceExe) { Ok ('файл службы на месте: ' + $ServiceExe) }
        else { Warn 'файла службы нет — регистрация «висячая»' }
    }
}

# --------------------------------------------------------------------------- #
Head '3. Файлы установки и права'
foreach ($f in @($ClientExe, $ServiceExe)) {
    if (Test-Path -LiteralPath $f) {
        $v = (Get-Item -LiteralPath $f).VersionInfo.FileVersion
        Ok ('есть: ' + (Split-Path $f -Leaf) + ' · версия ' + $v)
    } else { Warn ('нет файла: ' + $f) }
}
if (Test-Path -LiteralPath $AppDir) {
    $owner = (Get-Acl -LiteralPath $AppDir).Owner
    if ($owner -match 'Administrators|SYSTEM') { Ok ('владелец каталога: ' + $owner) }
    else { Warn ('неожиданный владелец каталога: ' + $owner); $problems += 'владелец каталога CSL-VPN' }
    # Наследование от Program Files обязательно: иначе установщик сочтёт права небезопасными.
    $acl = Get-Acl -LiteralPath $AppDir
    if ($acl.AreAccessRulesProtected) {
        Warn 'у каталога отключено наследование прав — установщик это отвергает'
        $problems += 'нарушено наследование прав в Program Files\CSL-VPN'
        if ($Fix) {
            & icacls.exe $AppDir /inheritance:e | Out-Null
            Ok 'наследование прав восстановлено'
        }
    } else { Ok 'наследование прав в порядке' }
} else { Info 'каталог Program Files\CSL-VPN ещё не создан' }

# --------------------------------------------------------------------------- #
Head '4. Хвосты прошлых установок'
$appcompat = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store'
$stale = @()
if (Test-Path $appcompat) {
    $props = (Get-ItemProperty -Path $appcompat).PSObject.Properties |
        Where-Object { $_.Name -match 'Setup-CslVpn|cslvpn' }
    foreach ($p in $props) { $stale += $p.Name }
}
if ($stale.Count -eq 0) { Ok 'записей от старых скриптов не найдено' }
else {
    foreach ($s in $stale) { Info ('запись: ' + $s) }
    $problems += 'записи AppCompatCache от скриптов Setup-CslVpn-*.ps1'
    if ($Fix) {
        foreach ($s in $stale) { Remove-ItemProperty -Path $appcompat -Name $s -ErrorAction SilentlyContinue }
        Ok ('удалено записей: ' + $stale.Count)
    }
}
# Старые профили скрипта (не мешают установке, но полезно видеть)
$scriptProfiles = Join-Path $env:ProgramData 'CSL-VPN\profiles'
if (Test-Path -LiteralPath $scriptProfiles) {
    $conf = @(Get-ChildItem -LiteralPath $scriptProfiles -Filter '*.conf' -ErrorAction SilentlyContinue)
    Info ('профили от Setup-CslVpn-WireGuard.ps1: ' + $conf.Count + ' шт. в ' + $scriptProfiles)
    Info 'их использует только скрипт; клиенту они не нужны и не мешают'
}
# Туннели WireGuard от скрипта
if (Test-Path -LiteralPath $WgExe) {
    $tunnels = @(Get-Service -Name 'WireGuardTunnel$cslvpn-*' -ErrorAction SilentlyContinue)
    if ($tunnels) {
        foreach ($t in $tunnels) { Info ('туннель скрипта: ' + ($t.Name -replace '^WireGuardTunnel\$','') + ' = ' + $t.Status) }
        if ($Fix) {
            foreach ($t in $tunnels) {
                $name = $t.Name -replace '^WireGuardTunnel\$', ''
                & $WgExe /uninstalltunnelservice $name 2>&1 | Out-Null
                Ok ('снят туннель ' + $name)
            }
        }
    } else { Ok 'туннелей cslvpn-* нет' }
} else { Info 'WireGuard не установлен' }

# --------------------------------------------------------------------------- #
Head '4b. Проверка запуска службы'
# Пробуем поднять службу и смотрим, что она записала в журнал: так видно стадию,
# на которой она падает (lease — мьютекс, profile-key — ключ реестра и т. д.).
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    $before = 0
    if (Test-Path -LiteralPath $SetupLog) { $before = (Get-Content -LiteralPath $SetupLog).Count }
    Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 4
    $svc2 = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    Info ('состояние после попытки запуска: ' + $svc2.Status)
    if (Test-Path -LiteralPath $SetupLog) {
        $newLines = @(Get-Content -LiteralPath $SetupLog | Select-Object -Skip $before)
        if ($newLines.Count -gt 0) {
            Info 'новые строки журнала:'
            $newLines | ForEach-Object { Info ('  ' + $_) }
            $fatal = $newLines | Where-Object { $_ -match 'fatal|error=' } | Select-Object -Last 1
            if ($fatal) {
                $problems += 'служба падает на старте: ' + $fatal
                Bad ('причина: ' + $fatal)
            }
        } else { Warn 'служба не оставила записей о старте' }
    }
} else { Info 'служба не зарегистрирована — сначала установите заново' }

# --------------------------------------------------------------------------- #
Head '4c. Ключи службы в реестре'
$regPaths = @(
    'HKLM:\SOFTWARE\CSL\VPN-Service\Profile',
    'HKLM:\SOFTWARE\CSL\VPN-Service',
    'HKLM:\SOFTWARE\CSL\VPN'
)
foreach ($rp in $regPaths) {
    if (Test-Path $rp) {
        $names = @((Get-Item $rp).GetValueNames())
        Info ($rp + ' -> ' + ($names -join ', '))
    } else { Info ($rp + ' -> нет') }
}
$profileKey = 'HKLM:\SOFTWARE\CSL\VPN-Service\Profile'
if (Test-Path $profileKey) {
    $rawValue = (Get-ItemProperty -Path $profileKey -Name 'ProfileV1' -ErrorAction SilentlyContinue).ProfileV1
    if ($null -ne $rawValue) {
        try { $null = $rawValue | ConvertFrom-Json; Ok 'профиль службы ProfileV1 читается' }
        catch {
            Bad 'профиль службы ProfileV1 повреждён — служба на нём упадёт'
            $problems += 'битый ключ ProfileV1 в HKLM\SOFTWARE\CSL\VPN-Service\Profile'
            if ($Fix) {
                Remove-ItemProperty -Path $profileKey -Name 'ProfileV1' -ErrorAction SilentlyContinue
                Ok 'ключ ProfileV1 удалён (профиль будет создан заново)'
            }
        }
    }
}

# --------------------------------------------------------------------------- #
Head '5. Журнал установки'
if (Test-Path -LiteralPath $SetupLog) {
    Ok ('журнал: ' + $SetupLog)
    Get-Content -LiteralPath $SetupLog -Tail 20 | ForEach-Object { Info $_ }
} else {
    Warn ('журнала нет: ' + $SetupLog + ' (появится после следующего запуска Setup.exe)')
}

# --------------------------------------------------------------------------- #
Head '6. События'
try {
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'System'; ProviderName = 'Service Control Manager'
        StartTime = (Get-Date).AddDays(-3) } -MaxEvents 40 -ErrorAction Stop |
        Where-Object { $_.Message -match 'CslVpnClient|CSL-VPN' } | Select-Object -First 8)
    if ($events.Count -eq 0) { Ok 'свежих событий по службе нет' }
    else { foreach ($e in $events) { Info ($e.TimeCreated.ToString('MM-dd HH:mm') + ' ' + $e.Id + ': ' + ($e.Message -replace '\s+', ' ')) } }
} catch { Info 'журнал System недоступен' }

# --------------------------------------------------------------------------- #
Head '7. Сеть и WireGuard'
try {
    $r = Invoke-WebRequest -Uri ($Server.TrimEnd('/') + '/api/v1/health') -UseBasicParsing -TimeoutSec 15
    Ok ('панель отвечает: ' + $r.StatusCode)
} catch { Warn ('панель недоступна: ' + $_.Exception.Message) }
if (Test-Path -LiteralPath $WgExe) {
    $ver = (Get-Item -LiteralPath $WgExe).VersionInfo.ProductVersion
    Ok ('WireGuard установлен: ' + $ver)
} else { Warn 'WireGuard for Windows не установлен — Setup.exe поставит его сам' }

# --------------------------------------------------------------------------- #
Head 'Итог'
if ($problems.Count -eq 0) {
    Ok 'явных помех не найдено — запускайте Setup.exe заново'
    Info 'Если снова ошибка, пришлите файл ' + $SetupLog + ' (в нём стадии старта службы)'
} else {
    foreach ($p in $problems) { Bad $p }
    if ($Fix) {
        Write-Host ''
        Ok 'исправления выполнены — запускайте Setup.exe заново'
    } else {
        Write-Host ''
        Warn 'перезапустите с ключом -Fix, чтобы снять эти помехи:'
        Info ('powershell -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -Fix')
    }
}
exit 0
