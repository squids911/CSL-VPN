<#
.SYNOPSIS
    CSL-VPN · сбор диагностики для отладки (без секретов).

.DESCRIPTION
    Запустите на ПК и пришлите вывод в чат. Скрипт НЕ читает приватные ключи
    и мастер-пароли: только версии, статусы служб, доступность сервера,
    наличие маршрутов, результат последнего handshake WireGuard и коды отказа RasClient для L2TP.

.PARAMETER Server
    Адрес сервера для проверки доступности.

.EXAMPLE
    .\Get-CslVpnDiagnostics.ps1 -Server https://37.17.55.196
#>
param([string]$Server = "https://v.csl.by")

# консоль в UTF-8: иначе кириллица приходит как «╨Я╤А╨╛╨▓╨╡╤А╨║╨░»
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    & cmd.exe /c chcp 65001 > $null
} catch { }

$out = [ordered]@{}
function Add($k, $v) { $out[$k] = $v }

try { $os = Get-CimInstance Win32_OperatingSystem } catch { $os = $null }
Add "Компьютер"       $env:COMPUTERNAME
Add "ОС"              "$($os.Caption) $($os.Version) ($((Get-CimInstance Win32_Processor | Select-Object -First 1).AddressWidth)-bit)"
Add "PowerShell"      $PSVersionTable.PSVersion.ToString()
Add "Администратор"   ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add "Python"          (try { (& python --version 2>&1) } catch { "нет" })
Add "WireGuard"       (Test-Path "C:\Program Files\WireGuard\wireguard.exe")
Add "SoftEther"       (Test-Path "C:\Program Files\SoftEther VPN Client\vpncmd.exe")
Add "IPsec (PolicyAgent)" (Get-Service PolicyAgent -ErrorAction SilentlyContinue).Status
Add "Служба CslVpnClient" (Get-Service CslVpnClient -ErrorAction SilentlyContinue).Status
Add "Туннель WireGuard"   (Get-Service "WireGuardTunnel`$cslvpn" -ErrorAction SilentlyContinue).Status
Add "Файлы клиента"   (Test-Path "$env:ProgramData\CSL-VPN\client.json")
Add "Сервер /health"  (try { (Invoke-RestMethod "$Server/api/v1/health" -TimeoutSec 10).status } catch { "нет: $($_.Exception.Message)" })
Add "Сети на сервере" (try { ((Invoke-RestMethod "$Server/api/v1/networks" -TimeoutSec 10) | ForEach-Object { $_.slug }) -join ", " } catch { "нет" })
Add "Маршруты 10.255" (try { (Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -like "10.255.*" } | ForEach-Object { "$($_.DestinationPrefix) -> $($_.NextHop)" }) -join "; " } catch { "нет" })
Add "Адаптеры WireGuard" (try { (Get-NetAdapter | Where-Object { $_.InterfaceDescription -like "*WireGuard*" } | ForEach-Object { "$($_.Name): $($_.Status)" }) -join "; " } catch { "нет" })
Add "Последние события" (try { (Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddHours(-2)} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'WireGuard|RasClient|IKEEXT' } | Select-Object -First 5 | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.ProviderName): $($_.Id)" }) -join "; " } catch { "нет" })
# L2TP: попытки подключения пишутся в журнал Application источником RasClient
# (20221 старт, 20222 попытка, 20223/20224 канал установлен, 20227 отказ с кодом).
# Печатаем только идентификатор события и код отказа: имена компьютера,
# пользователя и сети остаются на машине.
$l2tpMiniport = try {
    $devices = @(Get-PnpDevice -Class Net -ErrorAction Stop | Where-Object { $_.FriendlyName -match 'WAN Miniport \(L2TP\)' })
    if ($devices.Count -eq 0) { 'нет' }
    elseif (@($devices | Where-Object { [string]$_.Status -eq 'OK' }).Count -gt 0) { 'есть, OK' }
    else { 'есть, но ошибка' }
} catch { 'неизвестно' }
Add "L2TP WAN Miniport" $l2tpMiniport
$l2tpNat = try {
    $value = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\PolicyAgent' -Name 'AssumeUDPEncapsulationContextOnSendRule' -ErrorAction Stop).AssumeUDPEncapsulationContextOnSendRule
    "AssumeUDPEncapsulationContextOnSendRule=$value"
} catch { 'не задан (по умолчанию 0)' }
Add "L2TP NAT-T" $l2tpNat
$l2tpCodes = try {
    $events = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='RasClient'; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 40 -ErrorAction Stop)
    $items = @(foreach ($event in $events) {
        $stamp = $event.TimeCreated.ToString('MM-dd HH:mm')
        if ($event.Id -eq 20227) {
            $match = [regex]::Match($event.Message, 'error code returned on failure is (\d+)')
            if ($match.Success) { "$stamp 20227 код $($match.Groups[1].Value)" } else { "$stamp 20227" }
        } else { "$stamp $($event.Id)" }
    })
    if ($items.Count -eq 0) { 'нет событий за 7 дней' } else { ($items | Select-Object -Last 12) -join '; ' }
} catch { 'журнал Application недоступен' }
Add "L2TP попытки и коды" $l2tpCodes

$out.GetEnumerator() | ForEach-Object { "{0,-22} : {1}" -f $_.Key, $_.Value }
