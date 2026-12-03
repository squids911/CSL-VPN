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
Write-Step "Проверка SSH: $target"
& ssh @sshArgs $target "uname -sr && . /etc/os-release && echo `$PRETTY_NAME"
if ($LASTEXITCODE -ne 0) { Write-Err "SSH недоступен"; exit 2 }

Write-Step "Подготовка сервера (пакеты, каталоги)"
$prep = @'
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! command -v python3 >/dev/null || ! command -v tar >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq python3 python3-venv ca-certificates curl tar
fi
mkdir -p /opt/cslvpn
echo "prep-ok: $(. /etc/os-release && echo "$PRETTY_NAME")"
'@
& ssh @sshArgs $target $prep
if ($LASTEXITCODE -ne 0) { Write-Err "Не удалось подготовить сервер (пакеты/каталоги)"; exit 3 }

# ---------------------------------------------------------------------------
# Исходники заливаются с этого ПК по SSH: репозиторий приватный, и это избавляет
# от токенов/ключей на сервере. Нужна распакованная папка проекта (с server/).
# ---------------------------------------------------------------------------
function Test-ProjectRoot([string]$dir) {
    return (Test-Path (Join-Path $dir "server\cslvpn\main.py")) -and
           (Test-Path (Join-Path $dir "scripts\install-server.sh"))
}

function Find-ProjectRoot([string]$start) {
    # 1) скрипт лежит в <проект>\scripts\
    $parent = Split-Path -Parent (Split-Path -Parent $start)
    if ($parent -and (Test-ProjectRoot $parent)) { return $parent }
    # 2) скрипт лежит в корне проекта
    $parent = Split-Path -Parent $start
    if ($parent -and (Test-ProjectRoot $parent)) { return $parent }
    # 3) поиск вверх по дереву каталогов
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
    Write-Err "Не найден корень проекта (папка с server\cslvpn\main.py)."
    Write-Err "Распакуйте архив проекта целиком (или клонируйте репозиторий) и запустите скрипт из него."
    exit 4
}
Write-Step "Исходники: $root"

$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("cslvpn-" + [guid]::NewGuid().ToString("N").Substring(0,8))
$tarPath = Join-Path $tmpDir "cslvpn-src.tgz"
$tmpRemote = "/tmp/cslvpn-src-$(Get-Random).tgz"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
try {
    # каталог проекта без «тяжёлых» артефактов
    if (-not (Get-Command tar.exe -ErrorAction SilentlyContinue)) {
        Write-Err "Не найден tar.exe (Windows 10 1803+ его содержит). Обновите Windows или используйте ssh+scp вручную."
        exit 4
    }
    Write-Step "Упаковка проекта"
    & tar.exe -czf $tarPath -C $root `
        --exclude=.git --exclude=__pycache__ --exclude=.venv --exclude=node_modules `
        --exclude=dist --exclude=build --exclude=.pytest_cache --exclude=data .
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tarPath)) { Write-Err "Ошибка упаковки проекта"; exit 4 }

    Write-Step "Загрузка исходников на сервер ($([math]::Round((Get-Item $tarPath).Length/1MB,2)) МБ)"
    & scp @scpArgs $tarPath "${target}:$tmpRemote"
    if ($LASTEXITCODE -ne 0) { Write-Err "Не удалось загрузить архив (scp). Проверьте порт/пароль SSH."; exit 4 }

    # одинарный here-string: ничего не подставляет сам PowerShell
    $unpack = @'
set -Eeuo pipefail
mkdir -p /opt/cslvpn
tar -xzf __REMOTE__ -C /opt/cslvpn
rm -f __REMOTE__
echo "загружено с ПК: $(date -u +%FT%TZ), ветка: __BRANCH__" > /opt/cslvpn/.cslvpn-source
cat /opt/cslvpn/.cslvpn-source
'@
    $unpack = $unpack.Replace("__REMOTE__", $tmpRemote).Replace("__BRANCH__", $Branch)
    & ssh @sshArgs $target $unpack
    if ($LASTEXITCODE -ne 0) { Write-Err "Не удалось распаковать исходники на сервере"; exit 4 }
}
finally {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
}

Write-Step "Установка CSL-VPN (WireGuard, SoftEther, L2TP/IPsec, systemd)"
# TLS обслуживает внешний Nginx Proxy Manager: на узле nginx/certbot не нужны.
$install = "bash /opt/cslvpn/scripts/install-server.sh --domain $Domain --email $Email --branch $Branch --no-certbot"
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
