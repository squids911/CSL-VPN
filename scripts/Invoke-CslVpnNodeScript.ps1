<#
.SYNOPSIS
    Запуск серверного скрипта CSL-VPN на узле — без ручного копирования и имён файлов.

.DESCRIPTION
    Зачем: скрипты из репозитория (reset-ssh-host-keys.sh и др.) нужно выполнить
    на узле, а набирать scp/ssh с длинными именами неудобно (и легко поймать
    markdown-ссылку вместо имени файла).

    Скрипт:
      1. находит файл в локальном репозитории (или скачивает из GitHub API,
         если локальной копии нет);
      2. копирует его на узел в /tmp/cslvpn-<имя>;
      3. запускает там `bash /tmp/cslvpn-<имя> <аргументы>` и показывает вывод.

.EXAMPLE
    # показать ключи и план перегенерации (ничего не меняет)
    .\scripts\Invoke-CslVpnNodeScript.ps1 -Server 10.254.100.252 `
        -Script reset-ssh-host-keys.sh -ScriptArgs '--dry-run'

.EXAMPLE
    # перегенерировать host key узла
    .\scripts\Invoke-CslVpnNodeScript.ps1 -Server 10.254.100.252 `
        -Script reset-ssh-host-keys.sh

.EXAMPLE
    # посмотреть, что уже лежит в каталоге выгрузки на узле
    .\scripts\Invoke-CslVpnNodeScript.ps1 -Server 10.254.100.252 `
        -Script upload-client-artifacts.sh -ScriptArgs '--branch arena/4ce070d3-csl-vpn --list'
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$Script,
    [string]$ScriptArgs = "",
    [int]$Port = 22,
    [string]$User = "root",
    [string]$Key = "",
    [string]$Repo = "squids911/CSL-VPN",
    [string]$Ref = "arena/4ce070d3-csl-vpn",
    [switch]$StrictHostKey,
    [switch]$AskPassword,
    [switch]$LocalOnly,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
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

# ssh-keyscan/ssh-keygen: берём только stdout. Баннер «# host:22 SSH-2.0-…»
# приходит в stderr, а при $ErrorActionPreference = "Stop" PowerShell 5.1
# превращает его в фатальную NativeCommandError — поэтому вызываем здесь.
function Get-NativeStdout([string[]]$argv) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $exe = $argv[0]
        $rest = @()
        if ($argv.Length -gt 1) { $rest = $argv[1..($argv.Length - 1)] }
        return @(& $exe @rest 2>$null)
    } catch {
        return @()
    } finally {
        $ErrorActionPreference = $prev
    }
}

# Ключи для входа: если -Key не задан, пробуем типовые имена (пользователь держит
# ключ в ~/.ssh/cslvpn либо в стандартном id_ed25519/id_rsa). Несколько -i сразу —
# ssh перебирает их по порядку.
# Убрать из массива аргументов пару "<флаг> <значение>" (например "-o BatchMode=yes")
function Remove-OptionPairs([string[]]$argv, [string]$flag, [string]$value) {
    $out = New-Object System.Collections.ArrayList
    $i = 0
    while ($i -lt $argv.Count) {
        if ($argv[$i] -eq $flag -and ($i + 1) -lt $argv.Count -and $argv[$i + 1] -eq $value) {
            $i += 2
            continue
        }
        [void]$out.Add($argv[$i])
        $i++
    }
    return $out.ToArray()
}

function Get-CandidateKeys([string]$explicit) {
    $found = @()
    if ($explicit) {
        # ключ могли скопировать как markdown-ссылку: [id_ed25519](http://...)
        $clean = $explicit.Trim().Trim('"', "'")
        if ($clean -match '^\[(?<name>[^\]]+)\]\((?<url>[^)]+)\)$') {
            $clean = Join-Path (Split-Path -Parent $clean) $Matches['name']
        }
        if (-not (Test-Path $clean)) { Fail "нет файла ключа $explicit" }
        return @($clean)
    }
    if ($env:CSLVPN_SSH_KEY -and (Test-Path $env:CSLVPN_SSH_KEY)) {
        $found += $env:CSLVPN_SSH_KEY
    }
    foreach ($name in @("cslvpn", "cslvpn_ed25519", "id_ed25519", "id_ecdsa", "id_rsa")) {
        $p = Join-Path $env:USERPROFILE ".ssh\$name"
        if ((Test-Path $p) -and ($found -notcontains $p)) { $found += $p }
    }
    return $found
}

function Write-Step($m) { Write-Host "[node] $m" -ForegroundColor Cyan }
function Write-Warn($m) { Write-Host "[node] $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "[node] ОШИБКА: $m" -ForegroundColor Red; exit 1 }

# --- host key: принимаем смену ключа так же, как новый хост --------------------
# StrictHostKeyChecking=accept-new принимает НОВЫЙ хост, но НЕ смену ключа
# («has changed and you have requested strict checking»). Для узла за VPN это
# лишний барьер, поэтому: убираем старую запись (с бэкапом known_hosts) и
# сканируем ключ заново. Сообщаем, как проверить, что узел тот самый.
function Update-NodeHostKey([string]$hostName, [int]$sshPort) {
    $known = Join-Path $env:USERPROFILE ".ssh\known_hosts"
    if (Test-Path $known) {
        # ssh-keygen -R падает с «invalid line», если в файле есть битые строки —
        # поэтому всегда работаем с бэкапом и чиним только повреждённые строки.
        $backup = "$known.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"
        Copy-Item $known $backup -Force
        $lines = [System.IO.File]::ReadAllLines($known)
        $good = @($lines | Where-Object { Test-KnownHostsLine $_ })
        if ($good.Count -ne $lines.Count) {
            $bad = $lines.Count - $good.Count
            Write-Warn "в known_hosts $bad повреждённых строк — они удалены (бэкап: $backup)"
            [System.IO.File]::WriteAllLines($known, $good, (New-Object System.Text.UTF8Encoding($false)))
        }
        foreach ($h in @($hostName, "[${hostName}]:$sshPort")) {
            $rc = Invoke-Native @("ssh-keygen", "-R", $h)
            if ($rc -ne 0) { Write-Warn "ssh-keygen -R $h вернул $rc" }
        }
        Write-Step "запись ключа для $hostName обновлена (бэкап known_hosts: $backup)"
    } else {
        Write-Step "known_hosts ещё нет — ключ узла будет принят при первом подключении"
    }

    $scan = Get-NativeStdout @("ssh-keyscan", "-T", "5", "-p", "$sshPort", "-t", "rsa,ecdsa,ed25519", $hostName)
    if ($scan) {
        $tmp = Join-Path $env:TEMP ("scan-" + [guid]::NewGuid().ToString("N"))
        Set-Content -Path $tmp -Value $scan
        $fps = Get-NativeStdout @("ssh-keygen", "-lf", $tmp)
        Remove-Item $tmp -ErrorAction SilentlyContinue
        Write-Step "узел ${hostName}:$sshPort отдаёт:"
        foreach ($f in $fps) { Write-Host "    $f" }
        Write-Host "  Сверьте отпечаток с узлом: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" -ForegroundColor DarkYellow
    }
}

# Строка known_hosts: «хост[,хост] тип base64 [комментарий]».
# Допускаются маркеры @cert-authority/@revoked и хешированные имена (|1|...).
# Битые строки (частая причина «invalid line» в ssh-keygen -R) отбрасываются.
function Test-KnownHostsLine([string]$line) {
    $t = $line.Trim()
    if ($t -eq "" -or $t.StartsWith("#")) { return $true }
    if ($t -match '^@(cert-authority|revoked)\s+') {
        $t = ($t -split '\s+', 2)[1]
    }
    $parts = $t -split '\s+'
    if ($parts.Count -lt 3) { return $false }
    if ($parts[0] -eq "") { return $false }
    if ($parts[1] -notmatch '^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)(@openssh\.com)?|rsa-sha2-(256|512)|ssh-rsa-cert[^\s]*|ecdsa-sha2-nistp256-cert[^\s]*|ssh-ed25519-cert[^\s]*)(@openssh\.com)?$') { return $false }
    if ($parts[2] -notmatch '^[A-Za-z0-9+/]+={0,2}$') { return $false }
    return $true
}

# --- имя скрипта: только имя файла, без путей и кавычек ------------------------
if ($Script -notmatch '^[A-Za-z0-9._-]+\.(sh)$') {
    Fail "ожидается имя .sh-файла без пути, например reset-ssh-host-keys.sh (получено: $Script)"
}
if ($Server -notmatch '^[A-Za-z0-9_.:-]+$') { Fail "недопустимый адрес: $Server" }
if ($User -notmatch '^[a-z_][a-z0-9_-]*$') { Fail "недопустимый пользователь: $User" }

# --- 1. где взять файл: локальный репозиторий, иначе GitHub API ---------------
$root = Split-Path -Parent $PSScriptRoot
$local = Join-Path $PSScriptRoot $Script
$tempFile = Join-Path $env:TEMP ("cslvpn-" + [guid]::NewGuid().ToString("N") + "-" + $Script)

if (Test-Path $local) {
    Write-Step "файл из локального репозитория: $local"
    Copy-Item $local $tempFile -Force
} else {
    Write-Step "локальной копии нет — скачиваю $Script из $Repo@$Ref"
    $token = $env:GH_TOKEN
    if (-not $token) { Fail "нужен GH_TOKEN (репозиторий приватный) или локальная копия файла" }
    $uri = "https://api.github.com/repos/$Repo/contents/scripts/$Script" + "?ref=" + [uri]::EscapeDataString($Ref)
    try {
        Invoke-WebRequest -Uri $uri -Headers @{
            Authorization          = "Bearer $token"
            Accept                 = "application/vnd.github.raw"
            "X-GitHub-Api-Version" = "2022-11-28"
        } -OutFile $tempFile -UseBasicParsing
    } catch {
        Fail "не удалось скачать $Script : $($_.Exception.Message)"
    }
}

# PS 5.1 читает файл без BOM как ANSI (cp1251) — читаем явно как UTF-8,
# иначе в проверке ниже видна «кракозябра» вместо комментария.
$content = [System.IO.File]::ReadAllText($tempFile, [System.Text.Encoding]::UTF8)
if ($content -notmatch '#!/usr/bin/env bash') { Fail "скачанный файл не похож на bash-скрипт: $tempFile" }
Write-Step ("размер: {0:N0} байт, первая строка после shebang: {1}" -f `
    (Get-Item $tempFile).Length, (($content -split "`n")[1]))

if ($LocalOnly) {
    Write-Step "файл сохранён локально: $tempFile"
    Write-Step "запустите вручную: ssh -p $Port ${User}@${Server} 'bash /tmp/$Script ...'"
    exit 0
}

# --- 2. ssh/scp ---------------------------------------------------------------
foreach ($cmd in @("ssh", "scp")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { Fail "не найден $cmd (включите OpenSSH Client)" }
}
$policy = if ($StrictHostKey) { "yes" } else { "no" }   # запись ключа обновляется перед подключением
$sshBase = @("-p", "$Port", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=$policy", "-o", "UpdateHostKeys=no")
$scpBase = @("-P", "$Port", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=$policy", "-o", "UpdateHostKeys=no")
$keys = Get-CandidateKeys $Key
if ($keys.Count -gt 0) {
    Write-Step ("ключи для входа: " + ($keys -join ", "))
    foreach ($k in $keys) {
        $sshBase += @("-i", $k, "-o", "IdentitiesOnly=yes")
        $scpBase += @("-i", $k, "-o", "IdentitiesOnly=yes")
    }
} else {
    Write-Warn "ключи не найдены (ожидались ~/.ssh/cslvpn, id_ed25519, id_rsa) —"
    Write-Warn "укажите -Key <путь> или запустите с -AskPassword (ssh спросит пароль)"
}
if ($AskPassword) {
    # BatchMode=yes запрещает любые вопросы; для ввода пароля его надо снять
    # убираем пару "-o","BatchMode=yes" ЦЕЛИКОМ: если удалить только значение,
    # останется «-o» без аргумента → ssh: «no argument after keyword "-o"»
    $sshBase = Remove-OptionPairs $sshBase "-o" "BatchMode=yes"
    $scpBase = Remove-OptionPairs $scpBase "-o" "BatchMode=yes"
    Write-Step "режим с паролем: ssh/scp спросят пароль в этом окне"
}
$target = "$User@$Server"
$remotePath = "/tmp/cslvpn-$Script"

if (-not $StrictHostKey) {
    Update-NodeHostKey -hostName $Server -sshPort $Port
}

Write-Step "проверяю связь с ${target}:$Port"
$rc = Invoke-Native (@("ssh") + $sshBase + @($target, "echo ok"))
if ($rc -ne 0) {
    Fail ("ssh не подключается к ${target}. Если «Permission denied» — нужен ключ: " +
          "укажите -Key `$env:USERPROFILE\.ssh\cslvpn или запустите с -AskPassword. " +
          "Если «Host key verification failed» — .\scripts\Reset-CslSshHostKey.ps1 -Server $Server -Apply")
}

Write-Step "копирую на узел: $remotePath"
$rc = Invoke-Native (@("scp", "-q") + $scpBase + @($tempFile, "${target}:$remotePath"))
if ($rc -ne 0) { Fail "scp не удался" }

$runCmd = "bash $remotePath"
if ($ScriptArgs) { $runCmd = "$runCmd $ScriptArgs" }
if ($DryRun) {
    Write-Step "DryRun: на узле было бы выполнено: $runCmd"
    exit 0
}

# --- 3. запуск ----------------------------------------------------------------
Write-Step "запускаю на узле: $runCmd"
$rc = Invoke-Native (@("ssh") + $sshBase + @($target, $runCmd))
Remove-Item $tempFile -ErrorAction SilentlyContinue
if ($rc -ne 0) {
    Write-Host "[node] код возврата $rc" -ForegroundColor Yellow
    exit $rc
}
Write-Step "готово"
