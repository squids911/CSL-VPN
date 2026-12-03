<#
.SYNOPSIS
    CSL-VPN · развёртывание «с нуля» на свежем Ubuntu 26.04 по SSH (без предварительной подготовки сервера).

.DESCRIPTION
    Сценарий для случая «есть только IP и пароль root»:
      1. проверяет SSH-доступ;
      2. копирует на сервер минимальный bootstrap (bash) и запускает его;
      3. bootstrap ставит git/python, клонирует репозиторий и вызывает scripts/install-server.sh;
      4. в конце проверяет /api/v1/health и выводит параметры входа.

    Пароль root запрашивается интерактивно (OpenSSH) и нигде не сохраняется.
    Для полностью неинтерактивного режима заранее установите SSH-ключ (-IdentityFile).

.PARAMETER Server
    IP или домен сервера.

.PARAMETER Domain
    Публичный домен для панели/клиентов (A-запись должна указывать на сервер).

.PARAMETER Email
    E-mail для Let's Encrypt.

.PARAMETER User
    SSH-пользователь (root по умолчанию).

.PARAMETER Port
    Порт SSH.

.PARAMETER Repo
    Git-репозиторий (по умолчанию GitHub squids911/CSL-VPN).

.PARAMETER IdentityFile
    SSH-ключ (необязательно; без него спросит пароль).

.EXAMPLE
    .\Deploy-CslVpn.ps1 -Server 185.10.20.30 -Domain v.csl.by -Email admin@csl.by

.EXAMPLE
    .\Deploy-CslVpn.ps1 -Server 185.10.20.30 -Domain v.csl.by -Email admin@csl.by `
        -IdentityFile ~\.ssh\cslvpn_ed25519
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [string]$Domain = "v.csl.by",
    [string]$Email = "admin@csl.by",
    [string]$User = "root",
    [int]$Port = 22,
    [string]$Repo = "https://github.com/squids911/CSL-VPN.git",
    [string]$IdentityFile,
    [switch]$SkipTls
)

# TLS обслуживает внешний Nginx Proxy Manager — флаг оставлен для совместимости
# с прежними командами и больше ничего не переключает.

$ErrorActionPreference = "Stop"
function Write-Step($m) { Write-Host "[cslvpn] $m" -ForegroundColor Cyan }
function Write-Err($m)  { Write-Host "[cslvpn] $m" -ForegroundColor Red }

# ---------------------------------------------------------------------------
# Защита от потери UTF-8 BOM: PowerShell 5.1 читает файл без BOM как ANSI,
# кириллица превращается в мусор и парсер падает («Непредвиденная лексема»).
# Если файл сохранили заново без BOM — исправляем и перезапускаем себя.
# ---------------------------------------------------------------------------
$__raw = [System.IO.File]::ReadAllBytes($PSCommandPath)
if (-not ($__raw.Length -ge 3 -and $__raw[0] -eq 0xEF -and $__raw[1] -eq 0xBB -and $__raw[2] -eq 0xBF)) {
    [System.IO.File]::WriteAllBytes($PSCommandPath, ([byte[]](0xEF,0xBB,0xBF) + $__raw))
    Write-Host "[cslvpn] Файл был без UTF-8 BOM - кодировка исправлена." -ForegroundColor Yellow
    $__line = $MyInvocation.Line
    if ($__line) {
        Write-Host "[cslvpn] Перезапуск: $($__line.Trim())" -ForegroundColor Yellow
        & ([scriptblock]::Create($__line))
        exit $LASTEXITCODE
    }
    Write-Host "[cslvpn] Запустите скрипт ещё раз (кодировка уже исправлена)." -ForegroundColor Yellow
    exit 0
}

if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) {
    Write-Err "Нет OpenSSH. Выполните: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"
    exit 1
}

$sshArgs = @("-p", "$Port", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=30")
if ($IdentityFile) {
    $identity = $IdentityFile -replace '^~', $env:USERPROFILE
    $sshArgs += @("-i", $identity, "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new")
}

$target = "$User@$Server"
Write-Step "Проверка SSH: $target"
& ssh @sshArgs $target "uname -sr && . /etc/os-release && echo `$PRETTY_NAME"
if ($LASTEXITCODE -ne 0) { Write-Err "SSH недоступен"; exit 2 }

Write-Step "Bootstrap на сервере (пакеты, git, python)"
$bootstrap = @'
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! command -v git >/dev/null || ! command -v python3 >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq git python3 python3-venv ca-certificates curl
fi
if [ ! -d /opt/cslvpn/.git ]; then
  mkdir -p /opt
  git clone --quiet --depth 1 __REPO__ /opt/cslvpn
else
  git -C /opt/cslvpn fetch --quiet origin main && git -C /opt/cslvpn pull --quiet --ff-only origin main
fi
echo "bootstrap-ok: $(git -C /opt/cslvpn rev-parse --short HEAD)"
'@
$bootstrap = $bootstrap.Replace("__REPO__", $Repo)
& ssh @sshArgs $target $bootstrap
if ($LASTEXITCODE -ne 0) { Write-Err "Bootstrap не удался"; exit 3 }

Write-Step "Установка CSL-VPN (WireGuard, SoftEther, L2TP/IPsec, systemd)"
# TLS обслуживает внешний Nginx Proxy Manager: на узле nginx/certbot не нужны.
$install = "bash /opt/cslvpn/scripts/install-server.sh --domain $Domain --email $Email --no-certbot"
& ssh @sshArgs $target $install
if ($LASTEXITCODE -ne 0) { Write-Err "Установка завершилась ошибкой"; exit 4 }

Write-Step "Проверка сервиса"
& ssh @sshArgs $target "systemctl --no-pager --lines=0 status cslvpn-server; curl -fsS http://127.0.0.1:8080/api/v1/health; echo; grep -E '^CSLVPN_ADMIN_(USER|PASSWORD)=' /etc/cslvpn/server.env; echo; ip -4 -o addr show scope global | awk '{print `$2, `$4}'"

Write-Host ""
Write-Step "Готово!"
Write-Host "  Панель на узле: http://${Server}:8080"
Write-Host "  Публичный адрес: https://$Domain  (Nginx Proxy Manager → http://<IP узла>:8080)"
Write-Host "  Страница установки клиентов: https://$Domain/install"
Write-Host "  Логин:   admin, пароль — строка CSLVPN_ADMIN_PASSWORD выше"
Write-Host "  Далее:   панель → Сети → мастер-пароль → раздать клиентам"
Write-Host ""
Write-Host "  Проверка с ПК:  .\Connect-CslServer.ps1 -Server $Server -Command 'wg show; systemctl status softether-vpnserver --no-pager'"
