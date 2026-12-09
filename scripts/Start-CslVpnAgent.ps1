<#
.SYNOPSIS
    CSL-VPN · мастер настройки клиента/сервера с вашего ПК (Windows, PowerShell).

.DESCRIPTION
    Устанавливает/настраивает клиент CSL-VPN на этом ПК и (опционально) помогает
    подготовить сервер. Запуск:

        powershell -ExecutionPolicy Bypass -File Start-CslVpnAgent.ps1

    Что делает:
      1. Проверяет окружение: версия Windows, PowerShell, наличие Python, WireGuard.
      2. Ставит клиент (если не установлен): копирует пакет в ProgramData, создаёт ярлык.
      3. Принимает мастер-пароль сети и выполняет регистрацию через API сервера.
      4. Сохраняет .conf WireGuard и параметры остальных протоколов рядом с клиентом.
      5. Печатает диагностику для копирования в чат (без секретов).

    Скрипт не передаёт пароли по сети в открытом виде (только HTTPS) и не пишет
    мастер-пароль на диск.

.PARAMETER Server
    Адрес сервера CSL-VPN, например https://37.17.55.196 или https://v.csl.by.

.PARAMETER Network
    slug сети (например ofis-minsk). Если не указан — покажет список сетей.

.PARAMETER Password
    Мастер-пароль сети. Не рекомендуется указывать в командной строке —
    скрипт спросит его интерактивно, если параметр не задан.

.PARAMETER Protocol
    Активный протокол: wireguard | softether-sstp | softether-l2tp |
    l2tp-ipsec | softether-openvpn | softether-udp.

.PARAMETER Install
    Установить клиент на этот ПК (копирование + ярлык).

.PARAMETER Diagnostics
    Собрать диагностику для чата и завершить работу.

.EXAMPLE
    .\Start-CslVpnAgent.ps1 -Server https://v.csl.by -Diagnostics

.EXAMPLE
    .\Start-CslVpnAgent.ps1 -Server https://v.csl.by -Network ofis-minsk -Protocol wireguard
#>
[CmdletBinding()]
param(
    [string]$Server = "https://v.csl.by",
    [string]$Network,
    [string]$Password,
    [ValidateSet("wireguard", "softether-sstp", "softether-l2tp", "l2tp-ipsec",
        "softether-openvpn", "softether-udp")]
    [string]$Protocol = "wireguard",
    [switch]$Install,
    [switch]$Diagnostics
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
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

function Info($m)  { Write-Host "[CSL-VPN] $m" -ForegroundColor Cyan }
function Ok($m)    { Write-Host "[  OK   ] $m" -ForegroundColor Green }
function Warn($m)  { Write-Host "[ WARN  ] $m" -ForegroundColor Yellow }
function Fail($m)  { Write-Host "[ FATAL ] $m" -ForegroundColor Red }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------------------------------------------------------------- диагностика
function Get-Diagnostics {
    $d = [ordered]@{}
    $os = Get-CimInstance Win32_OperatingSystem
    $d["hostname"] = $env:COMPUTERNAME
    $d["os"] = $os.Caption
    $d["version"] = $os.Version
    $d["arch"] = (Get-CimInstance Win32_Processor | Select-Object -First 1).AddressWidth
    $d["powershell"] = $PSVersionTable.PSVersion.ToString()
    $d["admin"] = $isAdmin
    # PowerShell 5.1: `try` — оператор, не выражение; внутри значения словаря
    # он падает с «Имя "try" не распознано как имя командлета».
    try { $d["python"] = (& python --version 2>&1) } catch { $d["python"] = "нет" }
    $d["wireguard"] = Test-Path "C:\Program Files\WireGuard\wireguard.exe"
    $d["softether"] = Test-Path "C:\Program Files\SoftEther VPN Client\vpncmd.exe"
    $d["client_data"] = Test-Path "$env:ProgramData\CSL-VPN\client.json"
    $d["ipsec_service"] = (Get-Service PolicyAgent -ErrorAction SilentlyContinue).Status
    try { $d["server_reachable"] = (Invoke-RestMethod -Uri "$Server/api/v1/health" -TimeoutSec 10).status }
    catch { $d["server_reachable"] = "нет: $($_.Exception.Message)" }
    return $d
}

if ($Diagnostics) {
    Info "Диагностика окружения"
    Get-Diagnostics | ForEach-Object { $_ } | Format-List
    exit 0
}

# ---------------------------------------------------------------- 1. окружение
Info "CSL-VPN · агент настройки"
$os = Get-CimInstance Win32_OperatingSystem
Ok "ОС: $($os.Caption) $($os.Version) / PowerShell $($PSVersionTable.PSVersion)"
if (-not $isAdmin) { Warn "Скрипт запущен без прав администратора — установка WireGuard/службы будет недоступна" }

try {
    $health = Invoke-RestMethod -Uri "$Server/api/v1/health" -TimeoutSec 15
    Ok "Сервер доступен: $Server (версия $($health.version))"
} catch {
    Fail "Сервер $Server недоступен: $($_.Exception.Message)"
    Write-Host "  Проверьте адрес, DNS и что сервис запущен. Для самоподписанного сертификата:"
    Write-Host "  .\Start-CslVpnAgent.ps1 -Server $Server -SkipCertificateCheck"
    exit 1
}

# ---------------------------------------------------------------- 2. список сетей
Info "Загрузка списка сетей"
$nets = Invoke-RestMethod -Uri "$Server/api/v1/networks" -TimeoutSec 20
if (-not $nets) { Fail "На сервере нет доступных сетей"; exit 2 }
$i = 0
foreach ($n in $nets) {
    $i++
    $lock = if ($n.requires_password) { "🔒" } else { "  " }
    Write-Host ("  {0}. {1} {2,-24} {3,-16} устройств: {4,-4} онлайн: {5}" -f `
        $i, $lock, $n.name, $n.cidr, $n.members, $n.online)
}
if (-not $Network) {
    $choice = Read-Host "Выберите номер сети [1]"
    if (-not $choice) { $choice = "1" }
    if ($choice -match '^\d+$' -and [int]$choice -ge 1 -and [int]$choice -le $nets.Count) {
        $selected = $nets[[int]$choice - 1]
    } else {
        $selected = $nets | Where-Object { $_.slug -eq $choice } | Select-Object -First 1
    }
} else {
    $selected = $nets | Where-Object { $_.slug -eq $Network -or $_.name -eq $Network } | Select-Object -First 1
}
if (-not $selected) { Fail "Сеть не найдена"; exit 2 }
Ok "Сеть: $($selected.name) · $($selected.cidr) · протоколов: $($selected.protocols.Count)"

# ---------------------------------------------------------------- 3. регистрация
if (-not $Password -and $selected.requires_password) {
    $hint = if ($selected.password_hint) { " (подсказка: $($selected.password_hint))" } else { "" }
    $sec = Read-Host "Мастер-пароль сети$hint" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    $Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

$machineGuid = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Cryptography").MachineGuid
$body = @{
    network_slug = $selected.slug
    hostname     = $env:COMPUTERNAME
    device_os    = "windows"
    device_arch  = if ([Environment]::Is64BitOperatingSystem) { "x64" } else { "x86" }
    device_id    = $machineGuid
    protocol     = $Protocol
    master_password = $Password
    platform     = "desktop"
} | ConvertTo-Json -Compress

Info "Регистрация устройства на сервере"
try {
    $res = Invoke-RestMethod -Method Post -Uri "$Server/api/v1/enroll" -Body $body `
        -ContentType "application/json; charset=utf-8" -TimeoutSec 30
} catch {
    $detail = ""
    try { $detail = ($_.ErrorDetails.Message | ConvertFrom-Json).detail } catch { $detail = $_.Exception.Message }
    Fail "Сервер отклонил регистрацию: $detail"
    exit 3
}
Ok "Устройство зарегистрировано: $($res.vpn_ip) ($($res.network.name))"
Ok "Профили: $(($res.configs.PSObject.Properties.Name) -join ', ')"

# ---------------------------------------------------------------- 4. файлы профилей
$dir = Join-Path $env:ProgramData "CSL-VPN"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $dir "wireguard") | Out-Null
$wgPath = Join-Path $dir "wireguard\cslvpn.conf"
[IO.File]::WriteAllText($wgPath, $res.configs.wireguard.config, [Text.Encoding]::ASCII)
Ok "WireGuard: $wgPath"

foreach ($p in $res.configs.PSObject.Properties) {
    if ($p.Name -eq "wireguard") { continue }
    $path = Join-Path $dir ("cslvpn-{0}.txt" -f $p.Name)
    [IO.File]::WriteAllText($path, $p.Value.config, [Text.UTF8Encoding]::new($false))
}
[IO.File]::WriteAllText((Join-Path $dir "client.json"), (@{
    server = $Server; member_id = $res.member_id; agent_token = $res.agent_token
    network_slug = $res.network.slug; network_name = $res.network.name
    vpn_ip = $res.vpn_ip; protocol = $res.protocol
} | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
Ok "Состояние устройства и профили: $dir"

# ---------------------------------------------------------------- 5. подключение
Info "Подключение туннеля"
$wgExe = "C:\Program Files\WireGuard\wireguard.exe"
if ($Protocol -eq "wireguard") {
    if (Test-Path $wgExe) {
        if (-not $isAdmin) {
            Warn "Для установки туннеля нужны права администратора:"
            Write-Host "  & '$wgExe' /installtunnelservice '$wgPath'"
        } else {
            & $wgExe /installtunnelservice $wgPath | Out-Null
            Start-Sleep -Seconds 2
            $svc = Get-Service "WireGuardTunnel`$cslvpn" -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -eq "Running") { Ok "Туннель WireGuard запущен" }
            else { Warn "Служба туннеля не запустилась — проверьте $wgPath" }
        }
    } else {
        Warn "WireGuard не установлен. Скачайте: https://www.wireguard.com/install/"
        Warn "Затем: & '$wgExe' /installtunnelservice '$wgPath'"
    }
} else {
    Warn "Профиль $Protocol сохранён в $dir — подключение выполните клиентом CSL-VPN"
    Write-Host "  (L2TP/IPsec: панель → Сеть → Android/Windows-параметры; SSTP/OpenVPN — SoftEther-клиент)"
}

# ---------------------------------------------------------------- 6. отчёт
Write-Host ""
Ok "Готово."
Write-Host "  IP в сети:      $($res.vpn_ip)"
Write-Host "  Сеть:           $($res.network.name) ($($res.network.cidr))"
Write-Host "  Профили:        $dir"
Write-Host "  WireGuard:      $wgPath"
Write-Host "  Пинг проверки:  ping $($res.vpn_ip)`n"
Write-Host "Скопируйте в чат результат для отладки (секретов не содержит):"
Get-Diagnostics | Format-List
