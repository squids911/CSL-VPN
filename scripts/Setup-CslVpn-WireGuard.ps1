#requires -Version 5.1
<#
    CSL-VPN — установка клиента на Windows одной командой, только WireGuard.

    Что делает скрипт (без Python, без репозитория, без ручных шагов):
      1. спрашивает сервер, сеть и мастер-пароль (или берёт из ключей);
      2. регистрирует устройство через API панели и получает профили;
      3. ставит WireGuard for Windows (официальный MSI, проверка SHA-256);
      4. ИМПОРТИРУЕТ профили в WireGuard: копирует .conf в
         %ProgramFiles%\WireGuard\Data\Configurations, менеджер шифрует их в
         .conf.dpapi — туннели появляются в списке приложения и управляются из GUI;
      5. поднимает выбранный туннель как службу Windows (работает до входа в систему
         и после перезагрузки), проверяет handshake;
      6. печатает состояние и, если что-то не так, последние строки журнала.

    Запуск от администратора:
      powershell -ExecutionPolicy Bypass -File .\Setup-CslVpn-WireGuard.ps1

    Ключи:
      -Server  https://v.csl.by   адрес панели
      -Network test               slug сети (иначе покажется список)
      -Password 'CSL-XXXX-2027'   мастер-пароль сети (иначе спросит скрыто)
      -Exit                       активным сделать выход в интернет через узел
      -ImportOnly                 только импортировать профили в GUI, не поднимать службу
      -NoGui                      не импортировать в GUI (headless-сервер)
      -Status                     показать состояние
      -Uninstall                  снять туннели и профили CSL-VPN
      -Force                      перерегистрировать устройство (новые ключи)

    Профили:
      cslvpn-<сеть>            доступ к устройствам сети (split tunnel)
      cslvpn-<сеть>-internet   весь трафик через узел (выход в интернет)
    Одновременно активен только один из них: профиль выхода включает и сеть тоже.
#>
[CmdletBinding()]
param(
    [string]$Server = 'https://v.csl.by',
    [string]$Network = '',
    [string]$Password = '',
    [switch]$Exit,
    [switch]$ImportOnly,
    [switch]$NoGui,
    [switch]$Status,
    [switch]$Uninstall,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }

$MsiUrl     = 'https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi'
$MsiSha     = '76fcec042c5989c5b816cd32eaed1e5b1c3b998a4b1c9eca55f299e3314ef7e4'
$WgExe      = Join-Path ${env:ProgramFiles} 'WireGuard\wireguard.exe'
$WgConfigs  = Join-Path ${env:ProgramFiles} 'WireGuard\Data\Configurations'
$ProfileDir = Join-Path $env:ProgramData 'CSL-VPN\profiles'
$DeviceFile = Join-Path $env:ProgramData 'CSL-VPN\device-id'

function Say([string]$text) { Write-Host $text }
function Step([string]$text) { Write-Host ''; Write-Host ('== ' + $text) }
function Ok([string]$text) { Write-Host ('   ' + $text) }
function Fail([string]$text) { Write-Host ('ОШИБКА: ' + $text) -ForegroundColor Red }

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

# --------------------------------------------------------------------------- #
# WireGuard: вызовы wireguard.exe
# --------------------------------------------------------------------------- #
function Invoke-Wg([string[]]$arguments) {
    # wireguard.exe пишет ошибки в stderr; в PowerShell 5.1 при
    # ErrorActionPreference=Stop это превращается в исключение даже с 2>&1,
    # поэтому внутри функции строгий режим выключаем (область видимости — функция).
    $ErrorActionPreference = 'Continue'
    $out = ''
    try { $out = (& $WgExe @arguments 2>&1 | Out-String) } catch { $out = "$_" }
    return @{ Output = $out.Trim(); Code = $LASTEXITCODE }
}

function Ensure-WireGuard {
    if (Test-Path -LiteralPath $WgExe) { Ok 'WireGuard          : уже установлен'; return }
    $msi = Join-Path $env:TEMP 'wireguard-amd64-0.5.3.msi'
    Say '   Скачивание WireGuard MSI…'
    Invoke-WebRequest -Uri $MsiUrl -OutFile $msi -UseBasicParsing
    $hash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $MsiSha) { throw "SHA-256 MSI не совпал: $hash" }
    Ok 'SHA-256 MSI        : совпал'
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "msiexec вернул $($p.ExitCode)" }
    if (-not (Test-Path -LiteralPath $WgExe)) { throw 'WireGuard не установился' }
    Ok 'WireGuard          : установлен'
}

function Ensure-Manager {
    # Менеджер — это тот, кто превращает .conf в .conf.dpapi и показывает список в GUI.
    $existing = Get-Service -Name 'WireGuardManager' -ErrorAction SilentlyContinue
    if ($existing -and $existing.Status -eq 'Running') { return $true }
    [void](Invoke-Wg @('/installmanagerservice'))
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name 'WireGuardManager' -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Get-TunnelService([string]$name) {
    return Get-Service -Name "WireGuardTunnel`$$name" -ErrorAction SilentlyContinue
}

function Remove-TunnelService([string]$name) {
    if (Test-Path -LiteralPath $WgExe) { [void](Invoke-Wg @('/uninstalltunnelservice', $name)) }
    Start-Sleep -Milliseconds 400
}

function Install-TunnelService([string]$configPath) {
    $name = [IO.Path]::GetFileNameWithoutExtension($configPath) -replace '\.conf$', ''
    Remove-TunnelService $name
    [void](Invoke-Wg @('/installtunnelservice', $configPath))
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-TunnelService $name
        if ($svc -and $svc.Status -eq 'Running') { return $name }
        Start-Sleep -Milliseconds 500
    }
    $err = (Invoke-Wg @('/installtunnelservice', $configPath)).Output
    throw ("туннель $name не запустился. " + $err)
}

# --------------------------------------------------------------------------- #
# Профили: сохранение, импорт в GUI
# --------------------------------------------------------------------------- #
function Protect-Directory([string]$dir) {
    # В профилях лежат приватные ключи: доступ только SYSTEM и администраторам.
    $ErrorActionPreference = 'Continue'
    & icacls.exe $dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' /T /C | Out-Null
}

function Save-Profile([string]$name, [string]$content) {
    New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null
    Protect-Directory $ProfileDir
    $path = Join-Path $ProfileDir ($name + '.conf')
    # Без BOM и с LF: WireGuard разбирает файл как wg-quick(8).
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($path, ($content -replace "`r`n", "`n"), $utf8NoBom)
    return $path
}

function Import-ToGui([string]$confPath, [string]$name) {
    <#
        Автоматический импорт профиля в приложение WireGuard:
        менеджер следит за %ProgramFiles%\WireGuard\Data\Configurations и, увидев
        новый .conf, шифрует его в <name>.conf.dpapi (доступ — SYSTEM/админ),
        после чего удаляет открытый файл. Туннель появляется в списке GUI.
    #>
    if (-not (Ensure-Manager)) { return $null }
    if (-not (Test-Path -LiteralPath $WgConfigs)) {
        New-Item -ItemType Directory -Force -Path $WgConfigs | Out-Null
    }
    $dpapi = Join-Path $WgConfigs ($name + '.conf.dpapi')
    foreach ($stale in @($dpapi, (Join-Path $WgConfigs ($name + '.conf')))) {
        if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Force -ErrorAction SilentlyContinue }
    }
    $target = Join-Path $WgConfigs ($name + '.conf')
    Copy-Item -LiteralPath $confPath -Destination $target -Force
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $dpapi) { return $dpapi }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

function Remove-GuiProfiles {
    if (-not (Test-Path -LiteralPath $WgConfigs)) { return }
    foreach ($f in @(Get-ChildItem -LiteralPath $WgConfigs -Filter 'cslvpn-*' -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
        Ok ("Удалён профиль    : " + $f.Name)
    }
}

function Show-State {
    $services = @(Get-Service -Name 'WireGuardTunnel$cslvpn-*' -ErrorAction SilentlyContinue)
    if (-not $services) {
        Say '   Туннели CSL-VPN    : не подняты'
    } else {
        foreach ($svc in $services) {
            Say ("   Туннель            : {0} = {1}" -f ($svc.Name -replace '^WireGuardTunnel\$', ''), $svc.Status)
        }
    }
    if (Test-Path -LiteralPath $WgConfigs) {
        $imported = @(Get-ChildItem -LiteralPath $WgConfigs -Filter 'cslvpn-*' -ErrorAction SilentlyContinue)
        if ($imported) {
            Say ('   В списке WireGuard : ' + (($imported | ForEach-Object { $_.Name }) -join ', '))
        } else {
            Say '   В списке WireGuard : профилей CSL-VPN нет'
        }
    }
    foreach ($svc in $services) {
        $name = $svc.Name -replace '^WireGuardTunnel\$', ''
        $log = Join-Path ${env:ProgramFiles} "WireGuard\Data\Logs\$name.log"
        if (Test-Path -LiteralPath $log) {
            $tail = Get-Content -LiteralPath $log -Tail 3 -ErrorAction SilentlyContinue
            if ($tail) { $tail | ForEach-Object { Say ('     ' + $_) } }
        }
    }
    if ($services -and (Test-Path -LiteralPath $WgExe)) {
        $wg = Join-Path ${env:ProgramFiles} 'WireGuard\wg.exe'
        if (Test-Path -LiteralPath $wg) {
            foreach ($svc in $services) {
                $name = $svc.Name -replace '^WireGuardTunnel\$', ''
                $dump = ''
                try { $dump = (& $wg show $name 2>&1 | Out-String) } catch { }
                $hs = ($dump -split "`n" | Where-Object { $_ -match 'latest handshake' } | Select-Object -First 1)
                if ($hs) { Say ('     ' + $hs.Trim()) } else { Say '     handshake         : пока нет' }
            }
        }
    }
}

function Get-DeviceId([switch]$New) {
    if (-not $New -and (Test-Path -LiteralPath $DeviceFile)) {
        return (Get-Content -LiteralPath $DeviceFile -Raw).Trim()
    }
    $id = 'win-' + ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path (Split-Path $DeviceFile) | Out-Null
    Set-Content -LiteralPath $DeviceFile -Value $id -Encoding ASCII
    return $id
}

# --------------------------------------------------------------------------- #
# Основной сценарий
# --------------------------------------------------------------------------- #
if (-not (Test-Admin)) {
    Fail 'запустите это окно от имени администратора'
    exit 1
}

if ($Status) { Show-State; exit 0 }

if ($Uninstall) {
    Step 'Удаление туннелей и профилей CSL-VPN'
    foreach ($svc in @(Get-Service -Name 'WireGuardTunnel$cslvpn-*' -ErrorAction SilentlyContinue)) {
        $name = $svc.Name -replace '^WireGuardTunnel\$', ''
        Remove-TunnelService $name
        Ok ("Снят туннель      : " + $name)
    }
    Remove-GuiProfiles
    Ok ('Открытые профили  : ' + $ProfileDir + ' (оставлены; удалите вручную при необходимости)')
    exit 0
}

Step '1/4 Регистрация устройства'
$Server = $Server.TrimEnd('/')
Say ('   Сервер             : ' + $Server)
try { $health = Invoke-Api 'GET' '/api/v1/health' $null '' }
catch { Fail "сервер недоступен: $($_.Exception.Message)"; exit 3 }
if (-not $health -or $health.status -ne 'ok') { Fail 'сервер ответил, но не готов (health != ok)'; exit 3 }
# Версию и протоколы отдаёт /version (в /health их нет).
$version = ''
$protocols = @()
try {
    $info = Invoke-Api 'GET' '/api/v1/version' $null ''
    $version = $info.version
    $protocols = @($info.protocols)
} catch { }
if (-not $protocols.Count) { $protocols = @('wireguard') }
Say ('   Версия сервера     : ' + $version + ' · протоколы: ' + ($protocols -join ', '))

$networks = Invoke-Api 'GET' '/api/v1/networks' $null ''
if (-not $networks) { Fail 'сервер не отдал ни одной сети'; exit 4 }

if (-not $Network) {
    Say '   Доступные сети:'
    for ($i = 0; $i -lt $networks.Count; $i++) {
        Say ("     [{0}] {1} ({2}) — устройств {3}" -f ($i + 1), $networks[$i].name,
             $networks[$i].cidr, $networks[$i].members)
    }
    $pick = Read-Host -Prompt ('   Выберите сеть [1-' + $networks.Count + ']')
    $index = 0
    if (-not [int]::TryParse($pick, [ref]$index) -or $index -lt 1 -or $index -gt $networks.Count) {
        Fail 'некорректный выбор сети'; exit 4
    }
    $Network = $networks[$index - 1].slug
}
$target = $networks | Where-Object { $_.slug -eq $Network } | Select-Object -First 1
if (-not $target) { Fail "сеть '$Network' не найдена на сервере"; exit 4 }

if (-not $Password) { $Password = Read-Secret '   Мастер-пароль сети (ввод скрыт)' }
if (-not $Password) { Fail 'мастер-пароль не введён'; exit 5 }

$deviceId = Get-DeviceId -New:$Force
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
    Say '   Проверьте мастер-пароль сети (его выдаёт администратор) и доступность сервера.'
    exit 5
}
$Password = $null
Say ('   Устройство         : ' + $enroll.network.name + ' · ' + $enroll.vpn_ip)
Say ('   Профили от сервера : ' + (($enroll.configs.PSObject.Properties.Name) -join ', '))

$netConf = $enroll.configs.wireguard
$exitConf = $enroll.configs.'wireguard-exit'
if (-not $netConf -or -not ($netConf.config -is [string]) -or $netConf.config -notmatch '\[Interface\]') {
    Fail 'профиль WireGuard от сервера пустой или повреждён'; exit 6
}

$netName = 'cslvpn-' + $target.slug
$exitName = $netName + '-internet'
$netPath = Save-Profile $netName $netConf.config
Say ('   Профиль сети       : ' + $netPath)
$exitPath = $null
if ($exitConf -and ($exitConf.config -is [string]) -and $exitConf.config -match '\[Interface\]') {
    $exitPath = Save-Profile $exitName $exitConf.config
    Say ('   Профиль выхода     : ' + $exitPath)
}

Step '2/4 WireGuard for Windows'
Ensure-WireGuard

Step '3/4 Импорт профилей в WireGuard'
$netDpapi = $null
$exitDpapi = $null
if ($NoGui) {
    Ok 'Импорт в GUI       : пропущен (-NoGui), профили остаются в ProgramData'
} else {
    $netDpapi = Import-ToGui $netPath $netName
    if ($netDpapi) {
        Ok ('Импортирован       : ' + (Split-Path $netDpapi -Leaf) + ' (виден в списке WireGuard)')
    } else {
        Fail 'не удалось импортировать профиль в WireGuard — поднимаю туннель напрямую из .conf'
    }
    if ($exitPath) {
        $exitDpapi = Import-ToGui $exitPath $exitName
        if ($exitDpapi) {
            Ok ('Импортирован       : ' + (Split-Path $exitDpapi -Leaf) + ' (виден в списке WireGuard)')
        } else {
            Ok 'Профиль выхода     : импорт в GUI не удался, .conf сохранён в ProgramData'
        }
    }
}

Step '4/4 Туннель как служба Windows'
if ($ImportOnly) {
    Ok 'Служба             : не поднимаю (-ImportOnly): включите туннель в приложении WireGuard'
} else {
    $activeName = $netName
    $activeConf = $netDpapi
    if (-not $activeConf) { $activeConf = $netPath }
    if ($Exit) {
        if (-not $exitPath) { Fail 'сервер не выдал профиль выхода — включите функцию позже' }
        else {
            $activeName = $exitName
            $activeConf = $exitDpapi
            if (-not $activeConf) { $activeConf = $exitPath }
        }
    }
    # Одновременно держим только один туннель CSL-VPN: профиль выхода включает
    # и сеть (AllowedIPs = 0.0.0.0/0), второй адрес на том же участнике не нужен.
    foreach ($svc in @(Get-Service -Name 'WireGuardTunnel$cslvpn-*' -ErrorAction SilentlyContinue)) {
        $other = $svc.Name -replace '^WireGuardTunnel\$', ''
        if ($other -ne $activeName) { Remove-TunnelService $other; Ok ('Снят туннель      : ' + $other) }
    }
    $serviceName = Install-TunnelService $activeConf
    Ok ('Поднят туннель     : ' + $serviceName + ' (служба, работает до входа в систему)')

    # Ждём handshake, чтобы сразу показать результат, а не только «служба запущена».
    $wg = Join-Path ${env:ProgramFiles} 'WireGuard\wg.exe'
    if (Test-Path -LiteralPath $wg) {
        $handshake = $false
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $deadline) {
            $dump = ''
            try { $dump = (& $wg show $serviceName 2>&1 | Out-String) } catch { }
            if ($dump -match 'latest handshake') { $handshake = $true; break }
            Start-Sleep -Milliseconds 1000
        }
        if ($handshake) { Ok 'Handshake          : есть, канал установлен' }
        else { Ok 'Handshake          : пока нет (сервер недоступен или блокировка UDP — см. журнал ниже)' }
    }
}

Say ''
Say 'Состояние:'
Show-State
Say ''
Say 'Дальше:'
Say '  • туннели CSL-VPN видны в приложении WireGuard и переключаются двойным щелчком;'
Say ('    одновременно активен только один: "' + $netName + '" (сеть) либо "' + $exitName + '" (интернет через узел).')
Say '  • состояние:      .\Setup-CslVpn-WireGuard.ps1 -Status'
Say '  • снять всё:      .\Setup-CslVpn-WireGuard.ps1 -Uninstall'
Say '  • новый ключ:     .\Setup-CslVpn-WireGuard.ps1 -Force'
exit 0
