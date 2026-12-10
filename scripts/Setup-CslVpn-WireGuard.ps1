#requires -Version 5.1
<#
    CSL-VPN — установка и настройка клиента на Windows, только WireGuard.

    Что делает (без Python, без репозитория, без ручных шагов):
      1. спрашивает адрес сервера, сеть и мастер-пароль;
      2. регистрирует устройство через API панели и получает профили;
      3. сохраняет два профиля WireGuard:
           cslvpn-<сеть>.conf           — доступ к устройствам сети (split tunnel)
           cslvpn-<сеть>-internet.conf  — весь трафик через узел (выход в интернет);
      4. ставит WireGuard for Windows (официальный MSI, проверка SHA-256);
      5. поднимает сетевой профиль как службу Windows (работает до входа в систему);
      6. по желанию сразу включает выход в интернет через узел.

    Запуск от администратора:
      powershell -ExecutionPolicy Bypass -File .\Setup-CslVpn-WireGuard.ps1

    Ключи:
      -Server  https://v.csl.by      адрес панели
      -Network test                  slug сети (можно не указывать — покажется список)
      -Password 'CSL-XXXX-2027'      мастер-пароль сети (иначе спросит скрыто)
      -Exit                          включить выход в интернет через узел
      -Status                        только показать состояние
      -Uninstall                     снять туннели (WireGuard не удаляется)
      -Force                         перерегистрировать это устройство

    Ограничения: не меняет реестр, службы и сеть, кроме установки WireGuard MSI
    и создания собственных туннелей cslvpn-*. Маршруты заданы в профилях
    (AllowedIPs), вручную ничего добавлять не нужно.
#>
[CmdletBinding()]
param(
    [string]$Server = 'https://v.csl.by',
    [string]$Network = '',
    [string]$Password = '',
    [switch]$Exit,
    [switch]$Status,
    [switch]$Uninstall,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }

$MsiUrl = 'https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi'
$MsiSha = '76fcec042c5989c5b816cd32eaed1e5b1c3b998a4b1c9eca55f299e3314ef7e4'
$WgExe = Join-Path ${env:ProgramFiles} 'WireGuard\wireguard.exe'
$ProfileDir = Join-Path $env:ProgramData 'CSL-VPN\profiles'

function Say([string]$text) { Write-Host $text }
function Step([string]$text) { Write-Host ''; Write-Host ("== " + $text) }
function Fail([string]$text) { Write-Host ("ОШИБКА: " + $text) -ForegroundColor Red }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-Secret([string]$prompt) {
    $secure = Read-Host -Prompt $prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Invoke-Api([string]$method, [string]$path, $body, [string]$token) {
    $base = $Server.TrimEnd('/')
    $headers = @{ 'Accept' = 'application/json' }
    if ($token) { $headers['Authorization'] = "Bearer $token" }
    $params = @{
        Uri = "$base$path"; Method = $method; Headers = $headers
        UseBasicParsing = $true; TimeoutSec = 30
    }
    if ($null -ne $body) {
        $params['Body'] = [Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 6))
        $params['ContentType'] = 'application/json; charset=utf-8'
    }
    return Invoke-RestMethod @params
}

function Get-DeviceId {
    # Стабильный идентификатор устройства: повторный запуск не плодит участников.
    $path = Join-Path $env:ProgramData 'CSL-VPN\device-id'
    if (Test-Path -LiteralPath $path) { return (Get-Content -LiteralPath $path -Raw).Trim() }
    $id = 'win-' + ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    Set-Content -LiteralPath $path -Value $id -Encoding ASCII
    return $id
}

function Install-WireGuard {
    if (Test-Path -LiteralPath $WgExe) { Say 'WireGuard          : уже установлен'; return }
    $msi = Join-Path $env:TEMP 'wireguard-amd64-0.5.3.msi'
    Say 'Скачивание WireGuard MSI…'
    Invoke-WebRequest -Uri $MsiUrl -OutFile $msi -UseBasicParsing
    $hash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $MsiSha) { throw "SHA-256 MSI не совпал: $hash" }
    Say 'SHA-256 MSI         : совпал'
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "msiexec вернул $($p.ExitCode)" }
    if (-not (Test-Path -LiteralPath $WgExe)) { throw 'WireGuard не установился' }
    Say 'WireGuard          : установлен'
}

function Save-Profile([string]$dir, [string]$name, [string]$content) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $path = Join-Path $dir ($name + '.conf')
    # Без BOM: Windows PowerShell 5.1 пишет BOM в UTF8, а WireGuard не должен
    # спотыкаться на первом символе файла.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($path, ($content -replace "`r`n", "`n"), $utf8NoBom)
    return $path
}

function Remove-TunnelService([string]$name) {
    # wireguard.exe ругается "The specified service does not exist", если туннеля
    # ещё нет (первая установка). В PowerShell 5.1 при ErrorActionPreference=Stop
    # stderr нативной программы становится исключением даже с 2>&1, поэтому
    # внутри функции глушим строгий режим — это локальная область видимости.
    $ErrorActionPreference = 'Continue'
    try { & $WgExe /uninstalltunnelservice $name 2>&1 | Out-Null } catch { }
    Start-Sleep -Milliseconds 400
}

function Start-Tunnel([string]$confPath) {
    $name = [IO.Path]::GetFileNameWithoutExtension($confPath)
    Remove-TunnelService $name
    # Установка тоже может ругаться в stderr (например, «service already exists») —
    # факт запуска проверяем по состоянию службы, а не по коду возврата.
    $ErrorActionPreference = 'Continue'
    try { & $WgExe /installtunnelservice $confPath 2>&1 | Out-Null } catch { }
    Start-Sleep -Milliseconds 800
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name "WireGuardTunnel`$$name" -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') { return $svc.Name }
        Start-Sleep -Milliseconds 500
    }
    throw "туннель $name не запустился"
}

function Stop-Tunnel([string]$name) {
    if (Test-Path -LiteralPath $WgExe) { Remove-TunnelService $name }
}

function Show-State {
    $services = @(Get-Service -Name 'WireGuardTunnel$cslvpn-*' -ErrorAction SilentlyContinue)
    if (-not $services) { Say 'Туннели            : не установлены'; return }
    foreach ($svc in $services) {
        Say ("Туннель            : {0} = {1}" -f $svc.Name, $svc.Status)
        $name = $svc.Name -replace '^WireGuardTunnel\$', ''
        $log = Join-Path ${env:ProgramFiles} "WireGuard\Data\Logs\$name.log"
        if (Test-Path -LiteralPath $log) {
            Get-Content -LiteralPath $log -Tail 2 | ForEach-Object { Say ("  " + $_) }
        }
    }
}

# --------------------------------------------------------------------------- #
if (-not (Test-Admin)) {
    Fail 'запустите это окно от имени администратора'
    exit 1
}

if ($Status) { Show-State; exit 0 }

if ($Uninstall) {
    foreach ($svc in @(Get-Service -Name 'WireGuardTunnel$cslvpn-*' -ErrorAction SilentlyContinue)) {
        Stop-Tunnel ($svc.Name -replace '^WireGuardTunnel\$', '')
        Say ("Удалён туннель     : " + $svc.Name)
    }
    Say 'Профили в C:\ProgramData\CSL-VPN\profiles оставлены (удалите вручную при необходимости).'
    exit 0
}

Step '1/4 Регистрация устройства'
$Server = $Server.TrimEnd('/')
Say ("Сервер             : " + $Server)
try { $health = Invoke-Api 'GET' '/api/v1/health' $null '' }
catch { Fail "сервер недоступен: $($_.Exception.Message)"; exit 3 }
if (-not $health -or $health.status -ne 'ok') { Fail 'сервер ответил, но не готов (health != ok)'; exit 3 }
# Протоколы отдаёт /version, в /health их нет.
$version = ''
$protocols = @()
try {
    $info = Invoke-Api 'GET' '/api/v1/version' $null ''
    $version = $info.version
    $protocols = @($info.protocols)
} catch { }
Say ("Версия сервера     : " + $version + ' · протоколы: ' + ($(if ($protocols.Count) { $protocols -join ', ' } else { 'wireguard' })))

$networks = Invoke-Api 'GET' '/api/v1/networks' $null ''
if (-not $networks) { Fail 'сервер не отдал ни одной сети'; exit 4 }

if (-not $Network) {
    Say 'Доступные сети:'
    for ($i = 0; $i -lt $networks.Count; $i++) {
        Say ("  [{0}] {1} ({2}) — устройств {3}" -f ($i + 1), $networks[$i].name, $networks[$i].cidr, $networks[$i].members)
    }
    $pick = Read-Host -Prompt ('Выберите сеть [1-' + $networks.Count + ']')
    $index = 0
    if (-not [int]::TryParse($pick, [ref]$index) -or $index -lt 1 -or $index -gt $networks.Count) {
        Fail 'некорректный выбор сети'; exit 4
    }
    $Network = $networks[$index - 1].slug
}
$target = $networks | Where-Object { $_.slug -eq $Network } | Select-Object -First 1
if (-not $target) { Fail "сеть '$Network' не найдена на сервере"; exit 4 }

if (-not $Password) { $Password = Read-Secret 'Мастер-пароль сети (ввод скрыт)' }
if (-not $Password) { Fail 'мастер-пароль не введён'; exit 5 }

$deviceId = Get-DeviceId
$body = @{
    network_slug    = $target.slug
    hostname        = $env:COMPUTERNAME
    device_os       = 'windows'
    device_arch     = $(if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' })
    device_id       = $deviceId
    protocol        = 'wireguard'
    master_password = $Password
    platform        = 'desktop'
    os_version      = [Environment]::OSVersion.VersionString
}
try { $enroll = Invoke-Api 'POST' '/api/v1/enroll' $body '' }
catch {
    Fail "регистрация не удалась: $($_.Exception.Message)"
    Say 'Проверьте мастер-пароль сети (его выдаёт администратор) и доступность сервера.'
    exit 5
}
$Password = $null
Say ("Устройство         : " + $enroll.network.name + ' · ' + $enroll.vpn_ip)
Say ("Профили            : " + (($enroll.configs.PSObject.Properties.Name) -join ', '))

$netConf = $enroll.configs.wireguard
$exitConf = $enroll.configs.'wireguard-exit'
if (-not $netConf -or -not $netConf.config) { Fail 'сервер не выдал сетевой профиль WireGuard'; exit 6 }

if (-not ($netConf.config -is [string]) -or $netConf.config -notmatch '\[Interface\]') {
    Fail 'профиль WireGuard от сервера пустой или повреждён'
    exit 6
}
$netName = 'cslvpn-' + $target.slug
$netPath = Save-Profile $ProfileDir $netName $netConf.config
Say ("Профиль сети       : " + $netPath)
$exitPath = $null
if ($exitConf -and $exitConf.config) {
    $exitPath = Save-Profile $ProfileDir ($netName + '-internet') $exitConf.config
    Say ("Профиль выхода     : " + $exitPath)
}

Step '2/4 WireGuard for Windows'
Install-WireGuard

Step '3/4 Сетевой туннель'
$serviceName = Start-Tunnel $netPath
Say ("Туннель            : " + $serviceName + ' (работает и до входа в систему)')

Step '4/4 Выход в интернет через узел'
if ($Exit) {
    if (-not $exitPath) { Fail 'сервер не выдал профиль выхода — включите функцию позже'; exit 0 }
    try { $nodes = Invoke-Api 'GET' '/api/v1/exit-nodes' $null $enroll.agent_token }
    catch { $nodes = @() }
    if ($nodes) {
        Say ('Узел выхода        : ' + ($nodes[0].name) + ' (' + $nodes[0].host + ':' + $nodes[0].port + ')')
    }
    $exitService = Start-Tunnel $exitPath
    Say ("Туннель выхода     : " + $exitService)
    Say 'Весь трафик идёт в интернет через узел CSL-VPN. Отключить: -Exit снимается через -Uninstall или в клиенте.'
} else {
    Say 'Выход не включён. Включить сейчас: перезапустите с ключом -Exit.'
    if ($exitPath) { Say ("Профиль готов: " + $exitPath) }
}

Say ''
Say 'Готово. Проверка:'
Show-State
Say ''
Say 'Подсказки:'
Say '  • состояние туннелей: .\Setup-CslVpn-WireGuard.ps1 -Status'
Say '  • снять туннели:      .\Setup-CslVpn-WireGuard.ps1 -Uninstall'
Say '  • выход в интернет:   импортируйте *-internet.conf в приложении WireGuard'
Say '    (одновременно держите включённым только один профиль).'
exit 0
