<#
.SYNOPSIS
    Сброс/проверка host key узла на стороне Windows (known_hosts).

.DESCRIPTION
    Когда на узле перегенерировали ключи (scripts/reset-ssh-host-keys.sh),
    Windows продолжает ругаться «REMOTE HOST IDENTIFICATION HAS CHANGED».
    Этот скрипт:
      * показывает, что сейчас известно про узел (с отпечатками);
      * с -Apply удаляет старые записи для узла (с бэкапом known_hosts);
      * по желанию проверяет новый ключ по ожидаемому отпечатку (-Expect).

.EXAMPLE
    # что известно про узел
    .\scripts\Reset-CslSshHostKey.ps1 -Server 10.254.100.252

.EXAMPLE
    # удалить старые записи и принять новый ключ, сверив отпечаток
    .\scripts\Reset-CslSshHostKey.ps1 -Server 10.254.100.252 `
        -Apply -Expect "SHA256:cNQqwjr/YfPdur9BiqLxAnIXfwFEjaUurH5g8bbaklM"
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [int]$Port = 22,
    [switch]$Apply,
    [string]$Expect = ""
)

$ErrorActionPreference = "Stop"

try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    & cmd.exe /c chcp 65001 > $null
} catch { }

function Write-Step($m) { Write-Host "[known_hosts] $m" -ForegroundColor Cyan }
function Write-Warn($m) { Write-Host "[known_hosts] $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "[known_hosts] ОШИБКА: $m" -ForegroundColor Red; exit 1 }

# ssh-keyscan/ssh-keygen: берём только stdout. Баннер «# host:22 SSH-2.0-…»
# приходит в stderr, а при $ErrorActionPreference = "Stop" PowerShell 5.1
# превращает его в фатальную NativeCommandError — поэтому вызываем здесь.

# ssh/scp/ssh-keygen пишут служебные сообщения в stderr: при
# $ErrorActionPreference = "Stop" PowerShell 5.1 делает из них фатальную ошибку.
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

if ($Server -notmatch '^[A-Za-z0-9_.:-]+$') { Fail "недопустимый адрес: $Server" }

$known = Join-Path $env:USERPROFILE ".ssh\known_hosts"
if (-not (Test-Path $known)) { Write-Warn "нет файла $known — записей ещё нет" }

# --- 1. что известно сейчас ---------------------------------------------------
if (Test-Path $known) {
    $lines = Select-String -Path $known -Pattern ([regex]::Escape($Server)) |
        Where-Object { $_.Line -notmatch '^\s*#' }
    if ($lines.Count -eq 0) {
        Write-Step "записей для $Server нет"
    } else {
        Write-Step "в known_hosts найдено записей: $($lines.Count)"
        foreach ($l in $lines) {
            $parts = $l.Line -split '\s+'
            if ($parts.Length -lt 2) { continue }
            $tmp = Join-Path $env:TEMP ("hk-" + [guid]::NewGuid().ToString("N"))
            Set-Content -Path $tmp -Value ($parts[0] + " " + $parts[1]) -NoNewline
            $fp = (Get-NativeStdout @("ssh-keygen", "-l", "-f", $tmp)) -join " "
            Remove-Item $tmp -ErrorAction SilentlyContinue
            Write-Host ("    строка {0}: {1}" -f $l.LineNumber, $fp)
        }
    }
}

# --- 2. что отдаёт узел сейчас ------------------------------------------------
Write-Step "узел $Server`:$Port отдаёт:"
$scan = Get-NativeStdout @("ssh-keyscan", "-T", "5", "-p", "$Port", "-t", "rsa,ecdsa,ed25519", $Server)
if (-not $scan) {
    Write-Warn "ssh-keyscan не получил ключей (узел недоступен или закрыт)"
} else {
    $tmpAll = Join-Path $env:TEMP ("scan-" + [guid]::NewGuid().ToString("N"))
    Set-Content -Path $tmpAll -Value $scan
    $fps = Get-NativeStdout @("ssh-keygen", "-lf", $tmpAll)
    Remove-Item $tmpAll -ErrorAction SilentlyContinue
    foreach ($f in $fps) { Write-Host "    $f" }

    if ($Expect) {
        if ($fps -match [regex]::Escape($Expect)) {
            Write-Step "отпечаток совпал с ожидаемым — это нужный узел"
        } else {
            Fail "отпечаток НЕ совпал с ожидаемым ($Expect). Не принимайте ключ, пока не разберётесь"
        }
    }
}

if (-not $Apply) {
    Write-Step "изменений нет (добавьте -Apply, чтобы удалить старые записи)"
    exit 0
}

# --- 3. удалить старые записи -------------------------------------------------
if (Test-Path $known) {
    $backup = "$known.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"
    Copy-Item $known $backup -Force
    Write-Step "бэкап: $backup"
}
foreach ($h in @($Server, "[${Server}]:$Port")) {
    $rc = Invoke-Native @("ssh-keygen", "-R", $h)
    if ($rc -ne 0) { Write-Warn "ssh-keygen -R $h вернул $rc" }
}

Write-Step "готово. Проверка:"
Write-Host "  ssh -p $Port -i `$env:USERPROFILE\.ssh\cslvpn root@$Server `"echo ok`""
Write-Step "при первом подключении подтвердите новый отпечаток (yes)"
