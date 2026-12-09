$out = [ordered]@{}
function Add($k, $v) { $out[$k] = $v }
# Результат сохраняем в переменную: в PowerShell 5.1 `try` — оператор, его нельзя
# ставить внутрь выражения вроде Add "x" (try { ... } catch { ... }); такая
# строка падает с «Имя "try" не распознано как имя командлета».
function Test-PythonVersion {
    try { return (& python --version 2>&1) } catch { return 'нет' }
}
function Get-ServerHealth {
    try { return (Invoke-RestMethod "$Server/api/v1/health" -TimeoutSec 10).status }
    catch { return "нет: $($_.Exception.Message)" }
}
function Get-ServerNetworks {
    try { return ((Invoke-RestMethod "$Server/api/v1/networks" -TimeoutSec 10) | ForEach-Object { $_.slug }) -join ', ' }
    catch { return 'нет' }
}
function Get-CslRoutes {
    try { return (Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.DestinationPrefix -like '10.255.*' } | ForEach-Object { "$($_.DestinationPrefix) -> $($_.NextHop)" }) -join '; ' }
    catch { return 'нет' }
}
function Get-WireGuardAdapters {
    try { return (Get-NetAdapter -ErrorAction Stop | Where-Object { $_.InterfaceDescription -like '*WireGuard*' } | ForEach-Object { "$($_.Name): $($_.Status)" }) -join '; ' }
    catch { return 'нет' }
}
function Get-RecentEvents {
    try {
        return (Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddHours(-2)} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'WireGuard|RasClient|IKEEXT' } | Select-Object -First 5 | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.ProviderName): $($_.Id)" }) -join '; '
    } catch { return 'нет' }
}
function Get-L2tpMiniport {
    try {
        $devices = @(Get-PnpDevice -Class Net -ErrorAction Stop | Where-Object { $_.FriendlyName -match 'WAN Miniport \(L2TP\)' })
        if ($devices.Count -eq 0) { return 'нет' }
        if (@($devices | Where-Object { [string]$_.Status -eq 'OK' }).Count -gt 0) { return 'есть, OK' }
        return 'есть, но ошибка'
    } catch { return 'неизвестно' }
}
function Get-L2tpNatT {
    try {
        $value = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\PolicyAgent' -Name 'AssumeUDPEncapsulationContextOnSendRule' -ErrorAction Stop).AssumeUDPEncapsulationContextOnSendRule
        return "AssumeUDPEncapsulationContextOnSendRule=$value"
    } catch { return 'не задан (по умолчанию 0)' }
}
function Get-L2tpCodes {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='RasClient'; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 40 -ErrorAction Stop)
        $items = New-Object System.Collections.ArrayList
        foreach ($event in $events) {
            $stamp = $event.TimeCreated.ToUniversalTime().ToString('MM-dd HH:mm') + 'Z'
            if ($event.Id -eq 20227) {
                $match = [regex]::Match($event.Message, 'error code returned on failure is (\d+)')
                if ($match.Success) { [void]$items.Add("$stamp 20227 код $($match.Groups[1].Value)") }
                else { [void]$items.Add("$stamp 20227") }
            } else { [void]$items.Add("$stamp $($event.Id)") }
        }
        if ($items.Count -eq 0) { return 'нет событий за 7 дней' }
        return ($items | Select-Object -Last 12) -join '; '
    } catch { return 'журнал Application недоступен' }
}
function Get-UserVpnProfiles {
    # Профили VPN текущего пользователя (их видит rasdial). Служба работает под
    # SYSTEM и использует другой телефонный справочник, поэтому список может
    # быть пустым даже при работающем туннеле службы.
    try {
        $names = @(Get-VpnConnection -ErrorAction Stop | ForEach-Object { $_.Name })
        if ($names.Count -eq 0) { return 'нет профилей у пользователя' }
        return ($names | Select-Object -First 10) -join '; '
    } catch { return 'неизвестно' }
}

$os = $null
try { $os = Get-CimInstance Win32_OperatingSystem } catch { $os = $null }
Add "Компьютер"       $env:COMPUTERNAME
Add "ОС"              "$($os.Caption) $($os.Version) ($((Get-CimInstance Win32_Processor | Select-Object -First 1).AddressWidth)-bit)"
Add "PowerShell"      $PSVersionTable.PSVersion.ToString()
Add "Администратор"   ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add "Python"          (Test-PythonVersion)
Add "WireGuard"       (Test-Path "C:\Program Files\WireGuard\wireguard.exe")
Add "SoftEther"       (Test-Path "C:\Program Files\SoftEther VPN Client\vpncmd.exe")
Add "IPsec (PolicyAgent)" (Get-Service PolicyAgent -ErrorAction SilentlyContinue).Status
Add "Служба CslVpnClient" (Get-Service CslVpnClient -ErrorAction SilentlyContinue).Status
Add "Туннель WireGuard"   (Get-Service "WireGuardTunnel`$cslvpn" -ErrorAction SilentlyContinue).Status
Add "Файлы клиента"   (Test-Path "$env:ProgramData\CSL-VPN\client.json")
Add "Сервер /health"  (Get-ServerHealth)
Add "Сети на сервере" (Get-ServerNetworks)
Add "Маршруты 10.255" (Get-CslRoutes)
Add "Адаптеры WireGuard" (Get-WireGuardAdapters)
Add "Последние события" (Get-RecentEvents)
# L2TP: попытки подключения пишутся в журнал Application источником RasClient
# (20221 старт, 20222 попытка, 20223/20224 канал установлен, 20227 отказ с кодом).
# Время — UTC, чтобы совпадало с логами CI. Печатаем только идентификатор
# события и код отказа: имена компьютера, пользователя и сети остаются на машине.
Add "L2TP WAN Miniport" (Get-L2tpMiniport)
Add "L2TP NAT-T"        (Get-L2tpNatT)
Add "L2TP попытки и коды" (Get-L2tpCodes)
Add "Профили VPN пользователя" (Get-UserVpnProfiles)

$out.GetEnumerator() | ForEach-Object { "{0,-22} : {1}" -f $_.Key, $_.Value }
