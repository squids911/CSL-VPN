<#
.SYNOPSIS
    CSL-VPN · развёртывание на Ubuntu 26.04 по SSH с вашего ПК (PowerShell 5.1/7+).

.DESCRIPTION
    Сценарий «есть только IP и пароль root»:
      1. проверяет SSH-доступ одной короткой командой;
      2. пакует проект в tar.gz и вместе со скриптом установки копирует по scp
         (репозиторий приватный — git на сервере не нужен);
      3. запускает установку одной командой: sudo bash /tmp/cslvpn-deploy.sh ...
         (панель без nginx/certbot — TLS на внешнем Nginx Proxy Manager);
      4. печатает health, пароль администратора, адреса и порты.

    Передача сделана максимально «тупой»: никаких многострочных команд и никакого
    stdin — Windows PowerShell 5.1 портит и то, и другое («: invalid option name»).

    Пароль root запрашивается OpenSSH: 2 раза (scp + ssh), с ключом — ни одного.

.PARAMETER Server
    IP или домен сервера.

.PARAMETER Domain
    Публичный домен панели (A-запись указывает на Nginx Proxy Manager).

.PARAMETER Email
    E-mail администратора (для NPM/Let's Encrypt, подставляется в конфиг).

.PARAMETER User
    SSH-пользователь (root по умолчанию).

.PARAMETER Port
    Порт SSH.

.PARAMETER IdentityFile
    SSH-ключ (необязательно; без него спросит пароль).

.PARAMETER Branch
    Ветка репозитория (для режима git на сервере; при заливке с ПК — только метка).

.EXAMPLE
    .\scripts\Deploy-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -Domain v.csl.by -Email admin@csl.by

.EXAMPLE
    .\scripts\Deploy-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -IdentityFile ~\.ssh\cslvpn_ed25519
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [string]$Domain = "v.csl.by",
    [string]$Email = "admin@csl.by",
    [string]$User = "root",
    [int]$Port = 22,
    [string]$IdentityFile,
    [string]$Branch = "arena/4ce070d3-csl-vpn",
    [switch]$SkipTls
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
function Write-Step($m) { Write-Host "[cslvpn] $m" -ForegroundColor Cyan }
function Write-Err($m)  { Write-Host "[cslvpn] $m" -ForegroundColor Red }

# ssh/scp/tar пишут предупреждения в stderr; при $ErrorActionPreference = "Stop"
# PowerShell 5.1 превращает их в фатальную NativeCommandError. Все внешние
# команды запускаем через Invoke-Native: stderr перехватывается, ошибки не рвут скрипт.
function Invoke-Native([scriptblock]$cmd, [switch]$Quiet) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if ($Quiet) {
            & $cmd 2>$null | Out-Null
        } else {
            & $cmd 2>&1 | ForEach-Object { Write-Host "  $_" }
        }
    } catch {
        if (-not $Quiet) { Write-Host "  $_" -ForegroundColor DarkYellow }
    } finally {
        $ErrorActionPreference = $prev
    }
    return $LASTEXITCODE
}

# ---------------------------------------------------------------------------
# Защита от потери UTF-8 BOM: PowerShell 5.1 читает файл без BOM как ANSI,
# кириллица превращается в мусор и парсер падает («Непредвиденная лексема»).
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

foreach ($tool in @("ssh.exe", "scp.exe", "tar.exe")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Write-Err "Не найден $tool. Для OpenSSH: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"
        exit 1
    }
}

$sshArgs = @("-p", "$Port", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=30",
             "-o", "StrictHostKeyChecking=accept-new")
$scpArgs = @("-P", "$Port", "-o", "ConnectTimeout=20", "-o", "StrictHostKeyChecking=accept-new")
if ($IdentityFile) {
    $identity = $IdentityFile -replace '^~', $env:USERPROFILE
    if (-not (Test-Path $identity)) { Write-Err "Ключ не найден: $identity"; exit 1 }
    $sshArgs += @("-i", $identity, "-o", "IdentitiesOnly=yes")
    $scpArgs += @("-i", $identity, "-o", "IdentitiesOnly=yes")
}
$target = "$User@$Server"

# ---------------------------------------------------------------------------
# 0. Корень проекта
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
    exit 1
}
Write-Step "Проект: $root"

# ---------------------------------------------------------------------------
# 1. Проверка SSH — одна короткая строка, без переносов
# ---------------------------------------------------------------------------
Write-Step "Проверка SSH: $target (порт $Port)"
$rc = Invoke-Native { ssh @sshArgs $target "uname -sr; . /etc/os-release && echo `$PRETTY_NAME; id -u" }
if ($rc -ne 0) {
    Write-Err "SSH недоступен. Проверьте: ssh -p $Port $target"
    exit 2
}

# ---------------------------------------------------------------------------
# 2. Скрипт установки (локальный файл) + архив проекта → scp (один запрос пароля)
# ---------------------------------------------------------------------------
$deployScript = @'
#!/usr/bin/env bash
# CSL-VPN: распаковка загруженных исходников и запуск установщика.
# Аргументы: DOMAIN EMAIL BRANCH
set -Eeuo pipefail
DOMAIN="${1:-v.csl.by}"
EMAIL="${2:-admin@csl.by}"
BRANCH="${3:-main}"

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"
export DEBIAN_FRONTEND=noninteractive

echo "[cslvpn] сервер: $(uname -sr), $(. /etc/os-release && echo "$PRETTY_NAME")"

if ! command -v python3 >/dev/null || ! command -v tar >/dev/null; then
  echo "[cslvpn] установка python3 (нужен для сервиса)"
  $SUDO apt-get update -qq
  $SUDO apt-get install -y -qq python3 python3-venv ca-certificates curl tar coreutils
fi

$SUDO mkdir -p /opt/cslvpn
$SUDO tar -xzf /tmp/cslvpn-src.tgz -C /opt/cslvpn
rm -f /tmp/cslvpn-src.tgz
printf 'загружено с ПК: %s, ветка: %s\n' "$(date -u +%FT%TZ)" "$BRANCH" | $SUDO tee /opt/cslvpn/.cslvpn-source >/dev/null
echo "[cslvpn] исходники: $(cd /opt/cslvpn && ls -1 | tr '\n' ' ')"

echo "[cslvpn] запуск install-server.sh (это займёт 10-25 минут: SoftEther собирается из исходников)"
$SUDO bash /opt/cslvpn/scripts/install-server.sh --domain "$DOMAIN" --email "$EMAIL" --branch "$BRANCH" --no-certbot

echo
echo "=======================  ПРОВЕРКА  ======================="
set +e
systemctl --no-pager --lines=0 status cslvpn-server
echo "--- health"
if ! curl -fsS http://127.0.0.1:8080/api/v1/health; then
  echo
  echo "!!! панель не отвечает — последние строки журнала с ошибкой:"
  journalctl -u cslvpn-server -n 40 --no-pager | tail -40
  echo
  echo "Полная диагностика: sudo bash /opt/cslvpn/deploy/server/cslvpn-diagnose.sh"
fi
echo
echo "--- вход в панель"
$SUDO grep -E '^CSLVPN_ADMIN_(USER|PASSWORD)=' /etc/cslvpn/server.env
echo "--- адреса узла"
ip -4 -o addr show scope global | awk '{print $2, $4}'
echo "--- слушающие порты"
ss -lntup 2>/dev/null | grep -E ':(8080|443|4443|500|4500|1701|51820|1194|5555)\b' | head -14
echo "=========================================================="
'@

$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("cslvpn-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
$tarPath = Join-Path $tmpDir "cslvpn-src.tgz"
$shPath = Join-Path $tmpDir "cslvpn-deploy.sh"

try {
    Write-Step "Упаковка проекта"
    $rc = Invoke-Native -Quiet {
        tar.exe -czf $tarPath -C $root `
            --exclude=.git --exclude=__pycache__ --exclude=.venv --exclude=node_modules `
            --exclude=dist --exclude=build --exclude=.pytest_cache --exclude=data .
    }
    if ($rc -ne 0 -or -not (Test-Path $tarPath)) { Write-Err "Ошибка упаковки проекта"; exit 3 }

    # скрипт установки: UTF-8 без BOM, LF — bash не любит CRLF
    $deployScript = $deployScript -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($shPath, $deployScript, (New-Object System.Text.UTF8Encoding($false)))

    $sizeMb = [math]::Round((Get-Item $tarPath).Length / 1MB, 2)
    Write-Step "Копирование на сервер ($sizeMb МБ + скрипт) — запрос пароля SSH 1/2"
    $rc = Invoke-Native { scp @scpArgs $tarPath $shPath "${target}:/tmp/" }
    if ($rc -ne 0) {
        Write-Err "Не удалось скопировать файлы (scp). Проверьте порт/пользователя/пароль."
        exit 4
    }
}
finally {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# 3. Установка — одна короткая команда без переносов строк
# ---------------------------------------------------------------------------
Write-Step "Установка на сервере — запрос пароля SSH 2/2 (10-25 минут)"
# LC_ALL=C.UTF-8: одинаковая кодировка вывода независимо от локали сервера
$rc = Invoke-Native { ssh @sshArgs $target "export LC_ALL=C.UTF-8 LANG=C.UTF-8; sudo bash /tmp/cslvpn-deploy.sh '$Domain' '$Email' '$Branch'; rc=`$?; rm -f /tmp/cslvpn-deploy.sh; exit `$rc" }
if ($rc -ne 0) {
    Write-Err "Установка завершилась ошибкой (код $LASTEXITCODE). Смотрите вывод выше."
    Write-Err "Скрипт идемпотентен: повторный запуск безопасен."
    exit 5
}

Write-Host ""
Write-Step "Готово!"
Write-Host "  Панель на узле: http://${Server}:8080"
Write-Host "  Публичный адрес: https://$Domain  (Nginx Proxy Manager → http://<IP узла>:8080)"
Write-Host "  Страница установки клиентов: https://$Domain/install"
Write-Host "  Логин: admin, пароль — строка CSLVPN_ADMIN_PASSWORD выше"
Write-Host "  Далее: панель → Сети → мастер-пароль → раздать клиентам"
Write-Host ""
Write-Host "  Проверка с ПК: .\scripts\Connect-CslServer.ps1 -Server $Server -Port $Port -Command 'wg show'"
