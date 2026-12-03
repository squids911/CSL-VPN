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
# 1. SSH-ключ: только проверка (никаких запросов пароля на этом шаге)
#
# Важно: ssh.exe пишет "Permission denied" в stderr, а $ErrorActionPreference
# = "Stop" превращает это в фатальную ошибку PowerShell (NativeCommandError).
# Поэтому все вспомогательные вызовы идут через Invoke-Native: stderr
# перехватывается, код возврата — в $LASTEXITCODE, ошибки не «всплывают».
# ---------------------------------------------------------------------------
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
function Test-KeyLogin() {
    $rc = Invoke-Native -Quiet {
        ssh -p $Port -o BatchMode=yes -o StrictHostKeyChecking=accept-new `
            -o ConnectTimeout=10 -i $KeyPath -o IdentitiesOnly=yes $target "true"
    }
    return ($rc -eq 0)
}

# Вызов через cmd.exe: только так "" доходит до ssh-keygen как ПУСТАЯ строка
# (PowerShell 5.1 выбрасывает пустые аргументы, и ключ получает парольную фразу).
function Invoke-Cmd([string]$line, [switch]$Quiet) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if ($Quiet) { & cmd.exe /c $line 2>$null | Out-Null }
        else { & cmd.exe /c $line 2>&1 | ForEach-Object { Write-Host "  $_" } }
    } catch {
        if (-not $Quiet) { Write-Host "  $_" -ForegroundColor DarkYellow }
    } finally {
        $ErrorActionPreference = $prev
    }
    return $LASTEXITCODE
}
function New-CslKey([string]$path) {
    $dir = Split-Path -Parent $path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $line = 'ssh-keygen -q -t ed25519 -N "" -C "cslvpn@' + $env:COMPUTERNAME + '" -f "' + $path + '"'
    return (Invoke-Cmd $line)
}
function Test-KeyUsable([string]$path) {
    # -P "" и неверная фраза → ненулевой код: ключ под парольной фразой
    $rc = Invoke-Cmd ('ssh-keygen -y -P "" -f "' + $path + '" >nul 2>&1') -Quiet
    return ($rc -eq 0)
}

if (-not (Test-Path $KeyPath)) {
    Write-Step "Создаю SSH-ключ $KeyPath (без парольной фразы)"
    $rc = New-CslKey $KeyPath
    if ($rc -ne 0 -or -not (Test-Path $KeyPath)) {
        Write-Err "ssh-keygen не создал ключ (код $rc). Проверьте, что OpenSSH Client установлен."
        Write-Host "  Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"
        exit 1
    }
} elseif (-not (Test-KeyUsable $KeyPath)) {
    Write-Err "Ключ $KeyPath защищён парольной фразой — войти по нему без ввода фразы нельзя."
    Write-Host "  Удалите его и запустите скрипт снова:" -ForegroundColor Yellow
    Write-Host "    Remove-Item `"$KeyPath`", `"$KeyPath.pub`""
    Write-Host "  либо укажите другой путь: -KeyPath `"$env:USERPROFILE\.ssh\cslvpn2`""
    exit 1
}

$keyWorks = Test-KeyLogin
if (-not $keyWorks) {
    Write-Host ""
    Write-Host "  SSH-ключ ещё не установлен. Сейчас будет ОДИН запрос пароля SSH" -ForegroundColor Yellow
    Write-Host "  для $target — чтобы добавить ключ в authorized_keys." -ForegroundColor Yellow
    Write-Host "  Если сервер спросит про fingerprint — ответьте yes." -ForegroundColor Yellow
    Write-Host ""

    # ВАЖНО: ключ передаём аргументом, а НЕ через stdin — иначе stdin занят пайпом
    # и OpenSSH под Windows не может спросить пароль (сразу "Permission denied").
    $keyInstalled = $false
    $pubLine = (Get-Content "$KeyPath.pub" -Raw).Trim()
    $remoteCmd = "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && " +
                 "chmod 600 ~/.ssh/authorized_keys && (grep -qxF '$pubLine' ~/.ssh/authorized_keys || " +
                 "echo '$pubLine' >> ~/.ssh/authorized_keys) && echo KEY_INSTALLED"
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & ssh -p $Port -o StrictHostKeyChecking=accept-new -o ConnectTimeout=20 `
          -o PreferredAuthentications=password,keyboard-interactive,publickey `
          -o PubkeyAuthentication=no $target $remoteCmd 2>&1 | ForEach-Object { Write-Host "  $_" }
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($rc -eq 0) { $keyInstalled = (Test-KeyLogin) }
    if (-not $keyInstalled) {
        Write-Err "Не удалось войти по ключу (код $rc)."
        Write-Host "  Частые причины:" -ForegroundColor Yellow
        Write-Host "   * неверный пароль SSH (проверьте вручную: ssh -p $Port $target)"
        Write-Host "   * root не может входить по паролю: в /etc/ssh/sshd_config должно быть PermitRootLogin yes"
        Write-Host "   * вход по ключу запрещён: PubkeyAuthentication yes, AuthorizedKeysFile .ssh/authorized_keys"
        Write-Host "   * у root домашняя папка с неверными правами (chmod 700 /root, chmod 700 /root/.ssh)"
        Write-Host ""
        Write-Host "  Проверка с сервера (в консоли хостера или по паролю):" -ForegroundColor Yellow
        Write-Host "    grep -E 'PermitRootLogin|PubkeyAuthentication|AuthorizedKeysFile' /etc/ssh/sshd_config"
        Write-Host "    ls -ld /root /root/.ssh; tail -3 /root/.ssh/authorized_keys"
        Write-Host ""
        Write-Host "  Обходной путь без ключа (два запроса пароля, но рабочий прямо сейчас):" -ForegroundColor Yellow
        Write-Host "    .\scripts\Deploy-CslVpn.ps1 -Server $Server -Port $Port -Domain $Domain -Email $Email"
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
$prev = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & $deploy -Server $Server -Port $Port -User $User -Domain $Domain -Email $Email `
              -Branch $Branch -IdentityFile $KeyPath
    $deployRc = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prev
}
if ($deployRc -ne 0) { Write-Err "Развёртывание завершилось ошибкой (код $deployRc)"; exit $deployRc }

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
# server.env читают и bash, и systemd: значение со скобкой/пробелом ломает bash,
# поэтому оборачиваем в одинарные кавычки (их понимают оба).
quoted = pwd if pwd.replace("_", "").replace("-", "").replace(".", "").isalnum() else "'" + pwd + "'"
lines = p.read_text().splitlines() if p.exists() else []
out, found = [], False
for line in lines:
    if line.startswith("CSLVPN_ADMIN_PASSWORD="):
        out.append(f"CSLVPN_ADMIN_PASSWORD={quoted}")
        found = True
    else:
        out.append(line)
if not found:
    out.append(f"CSLVPN_ADMIN_PASSWORD={quoted}")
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
    $passRc = Invoke-Native -Quiet {
        scp -P $Port -i $KeyPath -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new `
            $tmp "${target}:/tmp/cslvpn-setpass.sh"
    }
    if ($passRc -eq 0) {
        # пароль — через stdin, в командной строке и в истории он не остаётся
        $passRc = Invoke-Native {
            $AdminPassword | ssh -p $Port -i $KeyPath -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new `
                $target "sudo bash /tmp/cslvpn-setpass.sh; rc=`$?; rm -f /tmp/cslvpn-setpass.sh; exit `$rc"
        }
    }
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
