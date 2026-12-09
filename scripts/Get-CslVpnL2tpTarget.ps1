<#
.SYNOPSIS
    CSL-VPN · почему не подключается L2TP: цель дозвона, журналы, живая попытка.

.DESCRIPTION
    Только чтение: профиль client.json, службы, маршруты, журналы Windows.
    Пароли, PSK, agent_token и приватные ключи не читаются и не печатаются.
    Необязательный -Action ipsec включает журнал аналитики IKEEXT на 70 секунд,
    запускает дозвон по одному уже существующему профилю и выключает журнал
    обратно; VPN-профили, службы и маршруты при этом не меняются.

.PARAMETER Action
    target — статическая картина (по умолчанию);
    ipsec  — плюс живая попытка дозвона с журналом IKEEXT.

.PARAMETER ProfileName
    Имя существующего профиля VPN для живой попытки. По умолчанию первый
    найденный профиль пользователя.

.EXAMPLE
    .\Get-CslVpnL2tpTarget.ps1

.EXAMPLE
    .\Get-CslVpnL2tpTarget.ps1 -Action ipsec
#>
[CmdletBinding()]
param(
    [ValidateSet('target', 'ipsec')]
    [string]$Action = 'target',
    [string]$ProfileName = ''
)

$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
} catch { }

function Write-Line([string]$Text) { Write-Host $Text }
function Show-Fail([string]$Text) { Write-Host "ОШИБКА: $Text" }

function Get-TargetFacts {
    param([string]$Path)
    $result = [ordered]@{
        Present = $false
        Size = 0
        ServerScheme = 'нет'
        Networks = 0
        Protocol = 'нет'
        Routes = 0
        Error = ''
    }
    if (-not (Test-Path -LiteralPath $Path)) { return $result }
    $result.Present = $true
    try {
        $info = Get-Item -LiteralPath $Path
        $result.Size = [int]$info.Length
        $state = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        $result.Error = 'файл не читается как JSON'
        return $result
    }
    $server = $state.server
    if ($server -is [string]) {
        $result.ServerScheme = 'нет'
        if ($server -match '^https?://') { $result.ServerScheme = 'есть' }
    }
    if ($null -ne $state.networks) {
        $names = @($state.networks.PSObject.Properties.Name)
        $result.Networks = $names.Count
        if ($names.Count -gt 0) {
            $first = $state.networks.PSObject.Properties[$names[0]].Value
            if ($null -ne $first) {
                if ($first.protocol -is [string] -and $first.protocol -match '^[a-z-]{3,20}$') {
                    $result.Protocol = $first.protocol
                }
                if ($first.network_cidr -is [string] -and $first.network_cidr -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') {
                    $result.Routes++
                }
                if ($first.extra_routes -is [string] -and $first.extra_routes.Trim().Length -gt 0) {
                    $result.Routes += @($first.extra_routes.Split(',')).Count
                }
            }
        }
    }
    return $result
}

function Get-WireGuardAdaptersState {
    try {
        $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.InterfaceDescription -like '*WireGuard*' })
        if ($adapters.Count -eq 0) { return 'нет адаптеров WireGuard' }
        return ($adapters | ForEach-Object { "$($_.Name): $($_.Status)" }) -join '; '
    } catch { return 'неизвестно' }
}

function Get-RasClientRecent {
    param([int]$Count = 6)
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'RasClient'; StartTime = (Get-Date).AddDays(-1) } -MaxEvents 40 -ErrorAction Stop)
        if ($events.Count -eq 0) { return 'нет событий за сутки' }
        $lines = foreach ($event in $events) {
            $stamp = $event.TimeCreated.ToUniversalTime().ToString('MM-dd HH:mm:ss') + 'Z'
            if ($event.Id -eq 20227) {
                $match = [regex]::Match($event.Message, 'error code returned on failure is (\d+)')
                if ($match.Success) { "$stamp 20227 code=$($match.Groups[1].Value)" } else { "$stamp 20227" }
            } elseif ($event.Id -eq 20222) { "$stamp 20222 dial($(Get-RasDialDeviceName $event.Message))" }
            else { "$stamp $($event.Id)" }
        }
        return (($lines | Select-Object -Last $Count) -join '; ')
    } catch { return 'журнал Application недоступен' }
}

function Get-RasDialDeviceName([string]$message) {
    # Только фиксированные имена мидапортов, без адресов и имён профиля.
    foreach ($name in @('WAN Miniport (L2TP)', 'WAN Miniport (SSTP)', 'WAN Miniport (PPTP)', 'WAN Miniport (IKEv2)', 'WAN Miniport (PPPOE)')) {
        if ($message -like "*$name*") { return $name }
    }
    return 'иное устройство'
}

function Get-L2tpOwnershipJournal {
    # Журнал принадлежит службе (HKLM): обычному пользователю он закрыт.
    try {
        $value = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\CSL\VPN-Service\RasOwnership' -Name 'OwnershipV1' -ErrorAction Stop).OwnershipV1
        if ($null -eq $value) { return 'пусто' }
        return 'запись есть (бинарный формат, без разбора)'
    } catch [System.UnauthorizedAccessException] { return 'закрыт для этого пользователя (владение у службы)' }
    catch { return 'нет или недоступен' }
}

function Format-Facts {
    param($Facts)
    if (-not $Facts.Present) {
        Show-Fail 'файл профиля клиента не найден'
        return
    }
    Write-Line ("Файл профиля          : есть, {0} байт" -f $Facts.Size)
    Write-Line ("Сервер в профиле      : {0}" -f $(if ($Facts.ServerScheme -eq 'есть') { 'адрес задан (значение скрыто)' } else { 'адрес не задан' }))
    Write-Line ("Сетей в профиле       : {0}" -f $Facts.Networks)
    Write-Line ("Протокол первой сети  : {0}" -f $Facts.Protocol)
    Write-Line ("Маршрутов у сети      : {0}" -f $Facts.Routes)
    Write-Line ("Адаптеры WireGuard    : {0}" -f (Get-WireGuardAdaptersState))
    Write-Line ("Журнал владения RAS   : {0}" -f (Get-L2tpOwnershipJournal))
    Write-Line ("RasClient (сутки)     : {0}" -f (Get-RasClientRecent))
}

$profilePath = Join-Path $env:ProgramData 'CSL-VPN\client.json'
Write-Line '== Состояние на этом ПК (только чтение) =='
try {
    Format-Facts (Get-TargetFacts -Path $profilePath)
} catch {
    Show-Fail 'не удалось собрать статическую картину'
}

if ($Action -ne 'ipsec') {
    Write-Line ''
    Write-Line 'Профиль, службы, маршруты и журналы не изменялись.'
    return
}

Write-Line ''
Write-Line '== Живая попытка дозвона (журнал IKEEXT на 70 секунд) =='
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Show-Fail 'нужны права администратора'
    return
}
$conn = $null
if ($ProfileName) {
    $conn = Get-VpnConnection -Name $ProfileName -ErrorAction SilentlyContinue
} else {
    $conn = Get-VpnConnection -ErrorAction SilentlyContinue | Select-Object -First 1
}
if ($null -eq $conn) {
    Show-Fail 'нет профиля VPN у пользователя: создайте профиль (--cli l2tp) или укажите -ProfileName'
    return
}
Write-Line ("Профиль               : {0}" -f $conn.Name)
Write-Line ("Сервер (скрыт)        : {0}" -f $(if ($conn.ServerAddress) { 'задан' } else { 'не задан' }))
Write-Line ("Тип туннеля           : {0}" -f $conn.TunnelType)
Write-Line ("Шифрование            : {0}" -f $conn.EncryptionLevel)
Write-Line ("SplitTunneling        : {0}" -f $conn.SplitTunneling)
$pskFlag = 'нет'
try {
    if ($null -ne $conn.L2tpPsk) { $pskFlag = 'задан' }
} catch { }
Write-Line ("L2TP PSK              : {0}" -f $pskFlag)
Write-Line ("Маршруты профиля      : {0}" -f (@($conn.Routes).Count))
$nat = 'не задан (0)'
try {
    $natValue = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\PolicyAgent' -Name 'AssumeUDPEncapsulationContextOnSendRule' -ErrorAction Stop).AssumeUDPEncapsulationContextOnSendRule
    $nat = "AssumeUDPEncapsulationContextOnSendRule=$natValue"
} catch { }
Write-Line ("NAT-T                 : {0}" -f $nat)

$before = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'RasClient'; StartTime = (Get-Date).AddSeconds(-2) } -MaxEvents 400 -ErrorAction SilentlyContinue)
$started = $false
try {
    wevtutil sl Microsoft-Windows-IKEEXT/Operational /e:true | Out-Null
    $started = $true
} catch {
    Write-Line 'Журнал IKEEXT недоступен, продолжаю без него.'
}
$cred = $null
try {
    $cred = Get-Credential -UserName 'noop' -Message 'Для дозвона нужны учётные данные профиля'
    if ($null -ne $cred) {
        # Пароль отдаётся только в аргументе процесса и не печатается.
        $dialed = & rasdial $conn.Name $cred.UserName $cred.GetNetworkCredential().Password 2>&1 | Out-String
    } else {
        $dialed = & rasdial $conn.Name 2>&1 | Out-String
    }
} catch {
    Write-Line ("rasdial вернул            : {0}" -f $_.Exception.Message)
} finally {
    if ($null -ne $cred) { $cred = $null }
}
Write-Line ("rasdial                    : {0}" -f ($dialed -join ' '))
if ($started) {
    Write-Line 'Ожидание 70 секунд для IKE…'
    Start-Sleep -Seconds 70
    try {
        $ike = @(Get-WinEvent -LogName 'Microsoft-Windows-IKEEXT/Operational' -MaxEvents 40 -ErrorAction Stop)
        if ($ike.Count -eq 0) {
            Write-Line 'IKE события             : нет записей (IKE мог не начаться)'
        } else {
            $summary = for ($i = 0; $i -lt [Math]::Min(12, $ike.Count); $i++) {
                $item = $ike[$i]
                "$($item.TimeCreated.ToUniversalTime().ToString('HH:mm:ss'))Z id=$($item.Id)"
            }
            Write-Line 'IKE события (id)        : {0}' -f ($summary -join '; ')
        }
    } catch {
        Write-Line 'IKE события             : недоступны'
    } finally {
        try { wevtutil sl Microsoft-Windows-IKEEXT/Operational /e:false | Out-Null } catch { }
    }
}
$after = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'RasClient'; StartTime = (Get-Date).AddSeconds(-180) } -MaxEvents 400 -ErrorAction SilentlyContinue)
$newEvents = @($after | Where-Object { $beforeIds -notcontains $_.RecordId } | Sort-Object RecordId | Select-Object -First 8)
if ($newEvents.Count -gt 0) {
    $lines = foreach ($event in $newEvents) {
        $stamp = $event.TimeCreated.ToUniversalTime().ToString('HH:mm:ss') + 'Z'
        if ($event.Id -eq 20227) {
            $match = [regex]::Match($event.Message, 'error code returned on failure is (\d+)')
            "$stamp 20227 code=$($match.Groups[1].Value)"
        } else { "$stamp $($event.Id)" }
    }
    Write-Line ("Новые события RasClient : {0}" -f ($lines -join '; '))
}
Write-Line ''
Write-Line 'Профили, службы, маршруты и параметры IPsec не изменялись.'
