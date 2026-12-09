$out = [ordered]@{}
function Add($k, $v) { $out[$k] = $v }
# Результат сохраняем в переменную: в PowerShell 5.1 `try` — оператор, его нельзя
# ставить внутрь выражения вроде Add "x" (try { ... } catch { ... }); такая
# строка падает с «Имя "try" не распознано как имя командлета».
function Test-PythonVersion {
    try { return (& python --version 2>&1) } catch { return 'нет' }
}
function Test-ServerUri {
    # "Недопустимый URI" появляется, если параметр пуст или в нём лишние пробелы
    # и кавычки: проверяем адрес до запроса и подставляем схему.
    $candidate = $Server
    if ([string]::IsNullOrWhiteSpace($candidate)) { return $false }
    $candidate = $candidate.Trim().Trim('"').Trim("'")
    if ($candidate -notmatch '^https?://') { $candidate = 'https://' + $candidate.TrimStart('/') }
    $parsed = $null
    if (-not [System.Uri]::TryCreate($candidate, [System.UriKind]::Absolute, [ref]$parsed)) { return $false }
    if ($parsed.Scheme -notin @('http', 'https')) { return $false }
    $script:ServerBase = $candidate.TrimEnd('/')
    return $true
}
function Get-ServerHealth {
    if (-not (Test-ServerUri)) { return 'нет: адрес сервера не задан или некорректен' }
    try { return (Invoke-RestMethod -Uri ($script:ServerBase + '/api/v1/health') -TimeoutSec 10).status }
    catch { return 'нет: сервер не ответил' }
}
function Get-ServerNetworks {
    if (-not (Test-ServerUri)) { return 'нет: адрес сервера не задан или некорректен' }
    try { return ((Invoke-RestMethod -Uri ($script:ServerBase + '/api/v1/networks') -TimeoutSec 10) | ForEach-Object { $_.slug }) -join ', ' }
    catch { return 'нет: сервер не ответил' }
}
function Get-ClientProfileFacts {
    # Секретов здесь нет: только наличие адреса, число сетей и имена протоколов.
    $path = Join-Path $env:ProgramData 'CSL-VPN\client.json'
    if (-not (Test-Path -LiteralPath $path)) { return 'файла нет' }
    try { $state = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json }
    catch { return 'файл не читается как JSON' }
    $serverState = 'не задан'
    if ($state.server -is [string] -and $state.server.Length -gt 0) {
        $serverState = 'задан'
        if ($state.server -notmatch '^https?://') { $serverState = 'задан без схемы (добавится https://)' }
    }
    $protocols = @()
    $networks = 0
    if ($null -ne $state.networks) {
        $names = @($state.networks.PSObject.Properties.Name)
        $networks = $names.Count
        foreach ($name in $names) {
            $item = $state.networks.PSObject.Properties[$name].Value
            if ($null -ne $item -and $item.protocol -is [string] -and $item.protocol -match '^[a-z-]{3,20}$') {
                $protocols += $item.protocol
            }
        }
    }
    return ("сервер: {0}; сетей: {1}; протоколы: {2}" -f $serverState, $networks, ($(if ($protocols.Count) { $protocols -join ', ' } else { 'нет' })))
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
        return (Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddHours(-2)} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'WireGuard' } | Select-Object -First 5 | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.ProviderName): $($_.Id)" }) -join '; '
    } catch { return 'нет' }
}
$os = $null
try { $os = Get-CimInstance Win32_OperatingSystem } catch { $os = $null }
Add "Компьютер"       $env:COMPUTERNAME
Add "ОС"              "$($os.Caption) $($os.Version) ($((Get-CimInstance Win32_Processor | Select-Object -First 1).AddressWidth)-bit)"
Add "PowerShell"      $PSVersionTable.PSVersion.ToString()
Add "Администратор"   ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add "Python"          (Test-PythonVersion)
Add "WireGuard"       (Test-Path "C:\Program Files\WireGuard\wireguard.exe")
Add "Служба CslVpnClient" (Get-Service CslVpnClient -ErrorAction SilentlyContinue).Status
Add "Туннель WireGuard"   (Get-Service "WireGuardTunnel`$cslvpn" -ErrorAction SilentlyContinue).Status
Add "Файлы клиента"   (Test-Path "$env:ProgramData\CSL-VPN\client.json")
Add "Сервер /health"  (Get-ServerHealth)
Add "Сети на сервере" (Get-ServerNetworks)
Add "Маршруты 10.255" (Get-CslRoutes)
Add "Адаптеры WireGuard" (Get-WireGuardAdapters)
Add "Последние события" (Get-RecentEvents)
Add "Профиль клиента"   (Get-ClientProfileFacts)

$out.GetEnumerator() | ForEach-Object { "{0,-22} : {1}" -f $_.Key, $_.Value }
