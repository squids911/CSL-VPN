<#
.SYNOPSIS
    CSL-VPN · развёртывание «с нуля» на свежем Ubuntu 26.04 по SSH (без предварительной подготовки сервера).

.DESCRIPTION
    Сценарий для случая «есть только IP и пароль root»:
      1. проверяет SSH-доступ;
      2. ставит на сервер python3/tar (если нужно) и создаёт /opt/cslvpn;
      3. пакует исходники проекта в tar.gz, заливает по scp и распаковывает в /opt/cslvpn
         (репозиторий приватный, git на сервере не нужен; копия помечается .cslvpn-source);
      4. вызывает scripts/install-server.sh (nginx не ставится — TLS на Nginx Proxy Manager);
      5. проверяет /api/v1/health и выводит параметры входа.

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
    Git-репозиторий (используется только если заливка исходников не удалась).

.PARAMETER IdentityFile
    SSH-ключ (необязательно; без него спросит пароль).

.EXAMPLE
    .\Deploy-CslVpn.ps1 -Server 185.10.20.30 -Domain v.csl.by -Email admin@csl.by

.EXAMPLE
    # скрипт запускается из распакованной папки проекта (рядом должна быть папка server)
    .\Deploy-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -Domain v.csl.by -Email admin@csl.by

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
    [string]$Branch = "arena/4ce070d3-csl-vpn",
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
$__path = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
$__raw = [System.IO.File]::ReadAllBytes($__path)
if (-not ($__raw.Length -ge 3 -and $__raw[0] -eq 0xEF -and $__raw[1] -eq 0xBB -and $__raw[2] -eq 0xBF)) {
    [System.IO.File]::WriteAllBytes($__path, ([byte[]](0xEF,0xBB,0xBF) + $__raw))
    Write-Host "[cslvpn] Файл был без UTF-8 BOM - кодировка исправлена: $__path" -ForegroundColor Yellow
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

$scpArgs = @("-P", "$Port", "-o", "ConnectTimeout=20")
if ($IdentityFile) {
    $scpArgs += @("-i", $identity, "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new")
}

$target = "$User@$Server"

# ---------------------------------------------------------------------------
# Правила передачи на сервер (важно для Windows PowerShell 5.1):
#   * многострочные команды НЕ передаются аргументом ssh — PowerShell 5.1
#     ломает кавычки, и на сервере получается «: invalid option name pefail»;
#   * скрипт передаётся через stdin: `ssh target 'sudo bash -s'` + файл в stdin;
#   * бинарные данные — отдельно через scp (bash «съедает» payload, если смешать
#     его со скриптом в одном stdin).
# Итого: 2 запроса пароля (scp + ssh). С ключом (-IdentityFile) — ни одного.
# ---------------------------------------------------------------------------
$sshBase = @("-p", "$Port", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=30", "-o", "StrictHostKeyChecking=accept-new")
$scpBase = @("-P", "$Port", "-o", "ConnectTimeout=20", "-o", "StrictHostKeyChecking=accept-new")
if ($IdentityFile) {
    $sshBase += @("-i", $identity, "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new")
    $scpBase += @("-i", $identity, "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new")
}

function Invoke-Remote {
    param([Parameter(Mandatory = $true)][string]$Script)
    $file = Join-Path ([IO.Path]::GetTempPath()) ("cslvpn-remote-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".sh")
    try {
        [System.IO.File]::WriteAllText($file, $Script, (New-Object System.Text.UTF8Encoding($false)))
        Get-Content -Raw -LiteralPath $file | & ssh @sshBase $target 'sudo bash -s'
        return $LASTEXITCODE
    }
    finally {
        Remove-Item -Force $file -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
# 1. Корень проекта
# ---------------------------------------------------------------------------
function Test-ProjectRoot([string]$dir) {
    return (Test-Path (Join-Path $dir "server\cslvpn\main.py")) -and
           (Test-Path (Join-Path $dir "scripts\install-server.sh"))
}
function Find-ProjectRoot([string]$start) {
    $cur = Split-Path -Parent $start
    while ($cur) {
        if (Test-ProjectRoot $cur) { return $cur }
        $next = Split-Path -Parent $cur
        if ($next -eq $cur) { break }
        $cur = $next
    }
    return $null
}
$__here = if ($MyInvocation.MyCommand.Path) { $MyInvocation.MyCommand.Path } else { $PSCommandPath }
$root = Find-ProjectRoot $__here
if (-not $root) {
    Write-Err "Не найден корень проекта (нужна папка с server\cslvpn\main.py)."
    Write-Err "Распакуйте/клонируйте проект целиком и запустите scripts\Deploy-CslVpn.ps1 из него."
    exit 4
}
Write-Step "Проект: $root"

# ---------------------------------------------------------------------------
# 2. Упаковка и загрузка исходников (репозиторий приватный — git на сервере не нужен)
# ---------------------------------------------------------------------------
$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("cslvpn-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$tarPath = Join-Path $tmpDir "cslvpn-src.tgz"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
try {
    Write-Step "Упаковка проекта"
    & tar.exe -czf $tarPath -C $root `
        --exclude=.git --exclude=__pycache__ --exclude=.venv --exclude=node_modules `
        --exclude=dist --exclude=build --exclude=.pytest_cache --exclude=data .
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tarPath)) { Write-Err "Ошибка упаковки проекта"; exit 4 }
    $sizeMb = [math]::Round((Get-Item $tarPath).Length / 1MB, 2)

    Write-Step "Загрузка исходников на сервер ($sizeMb МБ) — 1/2, запрос пароля SSH"
    & scp @scpBase $tarPath "${target}:/tmp/cslvpn-src.tgz"
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Не удалось загрузить архив. Проверьте порт $Port, пользователя $User и пароль."
        Write-Err "Если SSH вообще недоступен: ssh -p $Port $target 'echo ok'"
        exit 2
    }

    # -----------------------------------------------------------------------
    # 3. Распаковка + установка + проверка одной сессией
    # -----------------------------------------------------------------------
    Write-Step "Установка CSL-VPN на сервере (WireGuard, SoftEther, L2TP/IPsec) — 2/2"
    $remote = @'
set -Eeuo pipefail
SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"
export DEBIAN_FRONTEND=noninteractive

echo "[cslvpn] сервер: $(uname -sr), $(. /etc/os-release && echo "$PRETTY_NAME")"

if ! command -v python3 >/dev/null; then
  echo "[cslvpn] установка python3"
  $SUDO apt-get update -qq
  $SUDO apt-get install -y -qq python3 python3-venv ca-certificates curl tar coreutils
fi

$SUDO mkdir -p /opt/cslvpn
$SUDO tar -xzf /tmp/cslvpn-src.tgz -C /opt/cslvpn
rm -f /tmp/cslvpn-src.tgz
echo "[cslvpn] исходники: $(cd /opt/cslvpn && ls -1 | tr '\n' ' ')"
printf 'загружено с ПК: %s, ветка: %s\n' "$(date -u +%FT%TZ)" "__BRANCH__" | $SUDO tee /opt/cslvpn/.cslvpn-source >/dev/null

echo "[cslvpn] запуск install-server.sh"
$SUDO bash /opt/cslvpn/scripts/install-server.sh --domain "__DOMAIN__" --email "__EMAIL__" --branch "__BRANCH__" --no-certbot

echo
echo "=======================  ПРОВЕРКА  ======================="
set +e
systemctl --no-pager --lines=0 status cslvpn-server
echo "--- health"
curl -fsS http://127.0.0.1:8080/api/v1/health; echo
echo "--- вход в панель"
$SUDO grep -E '^CSLVPN_ADMIN_(USER|PASSWORD)=' /etc/cslvpn/server.env
echo "--- адреса узла"
ip -4 -o addr show scope global | awk '{print $2, $4}'
echo "--- слушающие порты"
ss -lntup 2>/dev/null | grep -E ':(8080|443|4443|500|4500|1701|51820|1194|5555)\b' | head -14
echo "=========================================================="
'@
    $remote = $remote.Replace("__BRANCH__", $Branch).Replace("__DOMAIN__", $Domain).Replace("__EMAIL__", $Email)
    if ((Invoke-Remote -Script $remote) -ne 0) {
        Write-Err "Установка завершилась ошибкой — см. вывод выше."
        Write-Err "Повторный запуск безопасен: скрипт идемпотентен."
        exit 5
    }
}
finally {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Step "Готово!"
Write-Host "  Панель на узле: http://${Server}:8080"
Write-Host "  Публичный адрес: https://$Domain  (Nginx Proxy Manager → http://<IP узла>:8080)"
Write-Host "  Страница установки клиентов: https://$Domain/install"
Write-Host "  Логин:   admin, пароль — строка CSLVPN_ADMIN_PASSWORD выше"
Write-Host "  Далее:   панель → Сети → мастер-пароль → раздать клиентам"
Write-Host ""
Write-Host "  Проверка с ПК:  .\Connect-CslServer.ps1 -Server $Server -Command 'wg show; systemctl status softether-vpnserver --no-pager'"
