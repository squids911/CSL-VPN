<#
.SYNOPSIS
    CSL-VPN · сбор диагностики для отладки (без секретов).

.DESCRIPTION
    Запустите на ПК и пришлите вывод в чат. Скрипт НЕ читает приватные ключи
    и мастер-пароли: только версии, статусы служб, доступность сервера,
    наличие маршрутов и результат последнего handshake WireGuard.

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

$out.GetEnumerator() | ForEach-Object { "{0,-22} : {1}" -f $_.Key, $_.Value }
