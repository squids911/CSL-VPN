<#
.SYNOPSIS
    CSL-VPN · подключение к серверу по SSH и запуск команды развёртывания.

.DESCRIPTION
    Запускается на вашем ПК (Windows 10/11/Server 2016+, PowerShell 5.1 или 7+).
    Использует штатный OpenSSH-клиент Windows (входит в Windows 10 1809+ / Server 2019+).

    Пароль НЕ хранится в скрипте: при первом подключении OpenSSH спросит его в консоли
    (или используйте ключ-аутентификацию — рекомендую).

.PARAMETER Server
    Адрес сервера (IP или домен), например 185.10.20.30 или v.csl.by.

.PARAMETER User
    Пользователь SSH (по умолчанию root; допускается пользователь с sudo).

.PARAMETER Port
    Порт SSH (по умолчанию 22).

.PARAMETER Deploy
    Запустить установку/обновление CSL-VPN на сервере (scripts/install-server.sh).

.PARAMETER Domain
    Домен сервиса (по умолчанию v.csl.by).

.PARAMETER Email
    E-mail для Let's Encrypt.

.PARAMETER Command
    Произвольная команда на сервере (вместо --Deploy).

.PARAMETER IdentityFile
    Путь к приватному SSH-ключу (например $env:USERPROFILE\.ssh\cslvpn_ed25519).

.EXAMPLE
    .\Connect-CslServer.ps1 -Server 185.10.20.30 -Deploy -Domain v.csl.by -Email admin@csl.by

.EXAMPLE
    .\Connect-CslServer.ps1 -Server v.csl.by -IdentityFile ~\.ssh\cslvpn_ed25519 `
        -Command "systemctl status cslvpn-server --no-pager; wg show"

.EXAMPLE
    # установить публичный ключ на сервер (однократно, спросит пароль)
    ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\cslvpn_ed25519
    type $env:USERPROFILE\.ssh\cslvpn_ed25519.pub | ssh root@185.10.20.30 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
#>
[CmdletBinding(DefaultParameterSetName = 'Deploy')]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [string]$User = "root",
    [int]$Port = 22,

    [Parameter(ParameterSetName = 'Deploy')][switch]$Deploy,
    [Parameter(ParameterSetName = 'Deploy')][string]$Domain = "v.csl.by",
    [Parameter(ParameterSetName = 'Deploy')][string]$Email = "admin@csl.by",
    [Parameter(ParameterSetName = 'Deploy')][string]$Branch = "arena/4ce070d3-csl-vpn",

    [Parameter(ParameterSetName = 'Command', Mandatory = $true)][string]$Command,

    [string]$IdentityFile,
    [switch]$AcceptNewHostKey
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

function Write-Step($msg) { Write-Host "[cslvpn] $msg" -ForegroundColor Cyan }
function Write-Warn($msg) { Write-Host "[cslvpn] $msg" -ForegroundColor Yellow }
function Write-Err($msg)  { Write-Host "[cslvpn] $msg" -ForegroundColor Red }

# ------------------------------------------------------------------ проверки
$ssh = Get-Command ssh.exe -ErrorAction SilentlyContinue
if (-not $ssh) {
    Write-Err "OpenSSH-клиент не найден. Установите компонент Windows:"
    Write-Host '  Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0'
    Write-Host '  (или Settings → Apps → Optional features → OpenSSH Client)'
    exit 1
}
Write-Step "SSH: $($ssh.Source)"

$target = "$User@$Server"
$sshArgs = @("-p", "$Port")
if ($IdentityFile) {
    $identity = $IdentityFile -replace '^~', $env:USERPROFILE
    if (-not (Test-Path $identity)) { Write-Err "Ключ не найден: $identity"; exit 1 }
    $sshArgs += @("-i", $identity, "-o", "IdentitiesOnly=yes")
}
if ($AcceptNewHostKey) {
    $sshArgs += @("-o", "StrictHostKeyChecking=accept-new")
}
$sshArgs += @("-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=30")

# ------------------------------------------------------------------ connect test
Write-Step "Проверка доступности $target :$Port ..."
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& ssh @sshArgs $target "echo cslvpn-ssh-ok" 2>&1 | ForEach-Object { Write-Host "  $_" }
$rcProbe = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($rcProbe -ne 0) {
    Write-Err "Не удалось подключиться. Проверьте адрес/порт/ключ или пароль."
    Write-Host "  Подсказка: ssh-copy-id или добавьте ключ в ~/.ssh/authorized_keys на сервере."
    exit 2
}

# ------------------------------------------------------------------ удалённая команда
if ($PSCmdlet.ParameterSetName -eq 'Command') {
    Write-Step "Выполняю команду на сервере"
    # команда уходит через stdin: PowerShell 5.1 ломает многострочные аргументы
    $Command | & ssh @sshArgs $target 'bash -s'
    exit $LASTEXITCODE
}

Write-Step "Установка/обновление CSL-VPN на сервере (домен $Domain)"

$remote = @'
set -Eeuo pipefail
SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"
if [ -f /opt/cslvpn/.cslvpn-source ]; then
  echo "[cslvpn] код залит с ПК ($(cat /opt/cslvpn/.cslvpn-source)) — обновление: Deploy-CslVpn.ps1"
elif [ -d /opt/cslvpn/.git ]; then
  $SUDO git -C /opt/cslvpn fetch --quiet origin __BRANCH__
  $SUDO git -C /opt/cslvpn checkout --quiet __BRANCH__
  $SUDO git -C /opt/cslvpn pull --quiet --ff-only origin __BRANCH__
else
  echo "[cslvpn] код на сервере не найден — сначала выполните Deploy-CslVpn.ps1" >&2
  exit 3
fi
$SUDO bash /opt/cslvpn/scripts/install-server.sh --domain __DOMAIN__ --email __EMAIL__ --branch __BRANCH__ --no-certbot
$SUDO grep -E '^CSLVPN_ADMIN_(USER|PASSWORD)=' /etc/cslvpn/server.env || true
curl -fsS http://127.0.0.1:8080/api/v1/health || curl -fsS "https://__DOMAIN__/api/v1/health"
'@
$remote = $remote.Replace("__BRANCH__", $Branch).Replace("__DOMAIN__", $Domain).Replace("__EMAIL__", $Email)

$tmpRemote = Join-Path ([IO.Path]::GetTempPath()) ("cslvpn-deploy-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".sh")
try {
    [System.IO.File]::WriteAllText($tmpRemote, $remote, (New-Object System.Text.UTF8Encoding($false)))
    Get-Content -Raw -LiteralPath $tmpRemote | & ssh @sshArgs "$target" 'sudo bash -s'
    $code = $LASTEXITCODE
}
finally {
    Remove-Item -Force $tmpRemote -ErrorAction SilentlyContinue
}
if ($code -ne 0) {
    Write-Err "Установка завершилась с ошибкой (код $code). Смотрите вывод выше."
    exit $code
}

Write-Step "Готово. Панель: https://$Domain  (пароль администратора — в выводе выше)"
Write-Host "  Проверка: ssh $target 'systemctl status cslvpn-server --no-pager'"
