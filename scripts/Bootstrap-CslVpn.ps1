<#
.SYNOPSIS
    CSL-VPN · одна команда: ключ SSH (пароль спросит один раз), развёртывание, пароль панели.

.DESCRIPTION
    Избавляет от многократного ввода паролей:
      1. если ключа нет — создаёт ed25519 и копирует его на сервер
         (пароль SSH спрашивается ОДИН раз, только на этом шаге);
      2. запускает scripts\Deploy-CslVpn.ps1 уже с ключом (-IdentityFile):
         scp и ssh идут без пароля;
      3. подставляет в /etc/cslvpn/server.env пароль администратора панели,
         который вы задаёте локально (или генерирует случайный), — его тоже не
         придётся искать в логах.

    Итог: пароль SSH — 1 раз за всё время, пароль панели — выбранный вами.

.PARAMETER Server
    IP или домен сервера.

.PARAMETER Port
    Порт SSH.

.PARAMETER Domain
    Публичный домен панели (A-запись → сервер Nginx Proxy Manager).

.PARAMETER Email
    E-mail администратора.

.PARAMETER AdminPassword
    Пароль администратора панели (минимум 8 символов). Не указан — сгенерируется.

.PARAMETER KeyPath
    Куда положить/взять ключ (по умолчанию ~\.ssh\cslvpn_ed25519).

.EXAMPLE
    .\scripts\Bootstrap-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -Domain v.csl.by -Email admin@csl.by
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [int]$Port = 22,
    [string]$User = "root",
    [string]$Domain = "v.csl.by",
    [string]$Email = "admin@csl.by",
    [string]$AdminPassword,
    [string]$KeyPath = "$env:USERPROFILE\.ssh\cslvpn_ed25519",
    [string]$Branch = "arena/4ce070d3-csl-vpn"
)

$ErrorActionPreference = "Stop"
function Write-Step($m) { Write-Host "[cslvpn] $m" -ForegroundColor Cyan }
function Write-Err($m)  { Write-Host "[cslvpn] $m" -ForegroundColor Red }

$target = "$User@$Server"
$deploy = Join-Path $PSScriptRoot "Deploy-CslVpn.ps1"
if (-not (Test-Path $deploy)) { Write-Err "нет $deploy — распакуйте проект целиком"; exit 1 }

# ---------------------------------------------------------------------------
# 0. Пароль администратора панели
# ---------------------------------------------------------------------------
function New-RandomPassword([int]$len = 16) {
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789".ToCharArray()
    -join (1..$len | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
}
$generatedPassword = $false
if (-not $AdminPassword) {
    $AdminPassword = New-RandomPassword 16
    $generatedPassword = $true
}
if ($AdminPassword.Length -lt 8) { Write-Err "Пароль администратора короче 8 символов"; exit 1 }

# ---------------------------------------------------------------------------
# 1. SSH-ключ: создать и один раз скопировать на сервер
# ---------------------------------------------------------------------------
if (-not (Test-Path $KeyPath)) {
    Write-Step "Создаю SSH-ключ $KeyPath (парольная фраза не запрашивается)"
    & ssh-keygen -t ed25519 -N '""' -f $KeyPath -C "cslvpn@$env:COMPUTERNAME" | Out-Null
}

# проверяем, работает ли ключ (без пароля)
& ssh -p $Port -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 `
     -i $KeyPath -o IdentitiesOnly=yes $target "true" 2>$null
$keyWorks = ($LASTEXITCODE -eq 0)

if (-not $keyWorks) {
    Write-Host ""
    Write-Host "  Введите пароль SSH для $target — это ЕДИНСТВЕННЫЙ запрос пароля." -ForegroundColor Yellow
    Write-Host "  (ключ $KeyPath будет добавлен в authorized_keys сервера)" -ForegroundColor Yellow
    Write-Host ""
    $pub = Get-Content "$KeyPath.pub" -Raw
    # одна короткая команда, пароль спросит OpenSSH интерактивно
    $pub.Trim() | & ssh -p $Port -o StrictHostKeyChecking=accept-new $target "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && echo key-installed"
    if ($LASTEXITCODE -ne 0) { Write-Err "Не удалось установить ключ (неверный пароль или нет доступа)"; exit 2 }

    & ssh -p $Port -o BatchMode=yes -i $KeyPath -o IdentitiesOnly=yes $target "true" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Ключ установлен, но вход по нему не работает: проверьте PermitRootLogin в /etc/ssh/sshd_config"
        exit 2
    }
    Write-Step "Ключ установлен — пароль SSH больше не понадобится"
} else {
    Write-Step "SSH-ключ уже работает: $KeyPath"
}

# ---------------------------------------------------------------------------
# 2. Развёртывание с ключом (без запросов пароля)
# ---------------------------------------------------------------------------
Write-Step "Развёртывание (scp + ssh по ключу)"
& $deploy -Server $Server -Port $Port -User $User -Domain $Domain -Email $Email `
           -Branch $Branch -IdentityFile $KeyPath
if ($LASTEXITCODE -ne 0) { Write-Err "Развёртывание завершилось ошибкой (код $LASTEXITCODE)"; exit $LASTEXITCODE }

# ---------------------------------------------------------------------------
# 3. Пароль администратора панели — в server.env (чтобы логи не пришлось читать)
# ---------------------------------------------------------------------------
Write-Step "Устанавливаю пароль администратора панели"
# пароль передаём по stdin через скрипт, а не аргументом (ps виден в списке процессов)
$script = @'
set -Eeuo pipefail
read -r NEWPASS
[ "${#NEWPASS}" -ge 8 ] || { echo "короткий пароль" >&2; exit 2; }

# 1) пароль в server.env (его читает служба при следующем старте).
#    Без sed: в пароле могут быть | & \ и другие спецсимволы.
NEWPASS="$NEWPASS" python3 - <<'PY' 2>/dev/null || printf 'CSLVPN_ADMIN_PASSWORD=%s\n' "$NEWPASS" >> /etc/cslvpn/server.env
import os, pathlib
p = pathlib.Path("/etc/cslvpn/server.env")
pwd = os.environ["NEWPASS"]
lines = p.read_text().splitlines() if p.exists() else []
out, found = [], False
for line in lines:
    if line.startswith("CSLVPN_ADMIN_PASSWORD="):
        out.append(f"CSLVPN_ADMIN_PASSWORD={pwd}")
        found = True
    else:
        out.append(line)
if not found:
    out.append(f"CSLVPN_ADMIN_PASSWORD={pwd}")
p.write_text("\n".join(out) + "\n")
PY

# 2) хеш в БД — чтобы пароль действовал сразу, без перезапуска
APP=/opt/cslvpn/server
PYTHONPATH="$APP" NEWPASS="$NEWPASS" /opt/cslvpn/.venv/bin/python - <<'PY'
import os
from sqlalchemy import select
from cslvpn.crypto import hash_password
from cslvpn.db import SessionLocal
from cslvpn.models import AdminUser

pwd = os.environ["NEWPASS"]
with SessionLocal() as db:
    changed = 0
    for user in db.scalars(select(AdminUser)):
        if user.role == "admin":
            user.password_hash = hash_password(pwd)
            user.is_active = True
            changed += 1
    db.commit()
print(f"пароль обновлён для {changed} администратор(ов)")
PY
'@

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("cslvpn-pass-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".sh")
try {
    [System.IO.File]::WriteAllText($tmp, ($script -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
    & scp -P $Port -i $KeyPath -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new $tmp "${target}:/tmp/cslvpn-setpass.sh" | Out-Null
    # пароль — через stdin, в командной строке и в истории он не остаётся
    $AdminPassword | & ssh -p $Port -i $KeyPath -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new `
        $target "sudo bash /tmp/cslvpn-setpass.sh; rc=`$?; rm -f /tmp/cslvpn-setpass.sh; exit `$rc"
    $passRc = $LASTEXITCODE
}
finally {
    Remove-Item -Force $tmp -ErrorAction SilentlyContinue
}
if ($passRc -ne 0) { Write-Err "Не удалось установить пароль администратора (код $passRc)"; }

Write-Host ""
Write-Step "Готово"
Write-Host "  Панель:  https://$Domain   (или http://${Server}:8080 — только для проверки)"
Write-Host "  Логин:   admin"
Write-Host "  Пароль:  $AdminPassword" -ForegroundColor Green
if ($generatedPassword) { Write-Host "  (пароль сгенерирован; сохраните его в менеджере паролей)" -ForegroundColor Yellow }
Write-Host "  Сменить позже: панель → Настройки → «Мой пароль»"
