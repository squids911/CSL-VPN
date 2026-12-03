<#
.SYNOPSIS
    Сохранить GitHub-токен на узле в ~/.cslvpn-gh-token (для выгрузки артефактов).

.DESCRIPTION
    Токен нужен только потому, что репозиторий приватный: по нему узел скачивает
    артефакты CI. Скрипт:
      1. спрашивает токен локально скрытым вводом (Read-Host -AsSecureString) —
         в историю PowerShell и в чат он не попадает;
      2. пишет его во временный файл на ПК и копирует на узел через scp
         (никакого экранирования кавычек в ssh-команде);
      3. на узле ставит права 600 и проверяет, что файл читается;
      4. удаляет временный файл и на ПК, и на узле;
      5. по -Verify сразу проверяет доступ к API (--list последних запусков CI).

    Права токена (fine-grained): Repository access — только этот репозиторий,
    Permissions: Actions = Read-only (Metadata включится автоматически).

.EXAMPLE
    .\scripts\Set-CslVpnGhToken.ps1 -Server 10.254.100.252 -Verify

.EXAMPLE
    # токен уже есть в переменной окружения (например, из менеджера секретов)
    .\scripts\Set-CslVpnGhToken.ps1 -Server 10.254.100.252 -FromEnv GH_TOKEN
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [int]$Port = 22,
    [string]$User = "root",
    [string]$Key = "",
    [string]$Repo = "squids911/CSL-VPN",
    [string]$Ref = "arena/4ce070d3-csl-vpn",
    [string]$FromEnv = "",
    [switch]$Verify,
    [switch]$StrictHostKey
)

$ErrorActionPreference = "Stop"

try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    & cmd.exe /c chcp 65001 > $null
} catch { }

function Invoke-Native([string[]]$argv) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $exe = $argv[0]
        $rest = @()
        if ($argv.Length -gt 1) { $rest = $argv[1..($argv.Length - 1)] }
        & $exe @rest 2>&1 | ForEach-Object { Write-Host "  $_" }
    } catch {
        Write-Host "  $_" -ForegroundColor DarkYellow
    } finally {
        $ErrorActionPreference = $prev
    }
    return $LASTEXITCODE
}

function Write-Step($m) { Write-Host "[token] $m" -ForegroundColor Cyan }
function Write-Warn($m) { Write-Host "[token] $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "[token] ОШИБКА: $m" -ForegroundColor Red; exit 1 }

if ($Server -notmatch '^[A-Za-z0-9_.:-]+$') { Fail "недопустимый адрес: $Server" }
if ($User -notmatch '^[a-z_][a-z0-9_-]*$') { Fail "недопустимый пользователь: $User" }
foreach ($cmd in @("ssh", "scp")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { Fail "не найден $cmd (OpenSSH Client)" }
}

# --- 1. токен -----------------------------------------------------------------
if ($FromEnv) {
    $token = [Environment]::GetEnvironmentVariable($FromEnv)
    if (-not $token) { Fail "переменная $FromEnv пуста" }
    Write-Step "токен взят из переменной окружения $FromEnv"
} else {
    $secure = Read-Host -AsSecureString "Вставьте GitHub token (ввод скрыт)"
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}
$token = "$token".Trim()
if ($token.Length -lt 20) { Fail "токен подозрительно короткий ($($token.Length) символов)" }
if ($token -match '\s') { Fail "в токене есть пробелы/переводы строк — скопируйте без них" }

# --- 2. ssh/scp ---------------------------------------------------------------
$policy = if ($StrictHostKey) { "yes" } else { "no" }
$sshBase = @("-p", "$Port", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=$policy", "-o", "UpdateHostKeys=no")
$scpBase = @("-P", "$Port", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=$policy", "-o", "UpdateHostKeys=no")

$candidates = @()
if ($Key) { $candidates = @($Key) }
else {
    if ($env:CSLVPN_SSH_KEY) { $candidates += $env:CSLVPN_SSH_KEY }
    foreach ($n in @("cslvpn", "cslvpn_ed25519", "id_ed25519", "id_ecdsa", "id_rsa")) {
        $p = Join-Path $env:USERPROFILE ".ssh\$n"
        if ((Test-Path $p) -and ($candidates -notcontains $p)) { $candidates += $p }
    }
}
foreach ($k in $candidates) {
    if (-not (Test-Path $k)) { Fail "нет файла ключа $k" }
    $sshBase += @("-i", $k, "-o", "IdentitiesOnly=yes")
    $scpBase += @("-i", $k, "-o", "IdentitiesOnly=yes")
}
$target = "$User@$Server"

Write-Step "проверяю связь с ${target}:$Port"
$rc = Invoke-Native (@("ssh") + $sshBase + @($target, "echo ok"))
if ($rc -ne 0) { Fail "ssh не подключается к $target (ключ? порт? host key?)" }

# --- 3. передача файла --------------------------------------------------------
$tmp = Join-Path $env:TEMP ("cslvpn-token-" + [guid]::NewGuid().ToString("N"))
$remoteTmp = "/tmp/.cslvpn-token-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
try {
    # WriteAllText без BOM и без перевода строки в конце
    [System.IO.File]::WriteAllText($tmp, $token, (New-Object System.Text.UTF8Encoding($false)))

    Write-Step "копирую на узел (через scp, без эха в командной строке)"
    $rc = Invoke-Native (@("scp", "-q") + $scpBase + @($tmp, "${target}:$remoteTmp"))
    if ($rc -ne 0) { Fail "scp не удался" }

    Write-Step "устанавливаю ~/.cslvpn-gh-token (600) и удаляю временные файлы"
    $rc = Invoke-Native (@("ssh") + $sshBase + @($target,
        "umask 077; install -m 600 '$remoteTmp' ~/.cslvpn-gh-token && rm -f '$remoteTmp' && " +
        "test -s ~/.cslvpn-gh-token && echo TOKEN_SAVED"))
    if ($rc -ne 0) { Fail "не удалось сохранить токен на узле" }
} finally {
    if (Test-Path $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}

# --- 4. проверка --------------------------------------------------------------
if ($Verify) {
    Write-Step "проверяю доступ к API (--list)"
    $cmd = "bash /tmp/cslvpn-upload-client-artifacts.sh --list --branch $Ref"
    $rc = Invoke-Native (@("ssh") + $sshBase + @($target, $cmd))
    if ($rc -ne 0) {
        Write-Warn "проверка не прошла: возможно, скрипт ещё не скопирован на узел"
        Write-Warn "скопируйте его и повторите:"
        Write-Warn "  & (Get-ChildItem .\scripts\Invoke-CslVpnNodeScript.ps1).FullName -Server $Server -Script upload-client-artifacts.sh -ScriptArgs '--list'"
        exit $rc
    }
}

Write-Step "готово. Токен лежит на узле в ~/.cslvpn-gh-token, права 600"
Write-Step "теперь можно выкладывать клиентов:"
Write-Host "  & (Get-ChildItem .\scripts\Upload-*.ps1).FullName -Server $Server -Branch $Ref -UseServerToken"
