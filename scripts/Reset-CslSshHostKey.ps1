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
            $fp = & ssh-keygen -l -f $tmp 2>$null
            Remove-Item $tmp -ErrorAction SilentlyContinue
            Write-Host ("    строка {0}: {1}" -f $l.LineNumber, $fp)
        }
    }
}

# --- 2. что отдаёт узел сейчас ------------------------------------------------
Write-Step "узел $Server`:$Port отдаёт:"
$scan = & ssh-keyscan -T 5 -p $Port -t rsa,ecdsa,ed25519 $Server 2>$null
if (-not $scan) {
    Write-Warn "ssh-keyscan не получил ключей (узел недоступен или закрыт)"
} else {
    $tmpAll = Join-Path $env:TEMP ("scan-" + [guid]::NewGuid().ToString("N"))
    Set-Content -Path $tmpAll -Value $scan
    $fps = & ssh-keygen -lf $tmpAll 2>$null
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
    & ssh-keygen -R $h 2>&1 | ForEach-Object { Write-Host "  $_" }
}

Write-Step "готово. Проверка:"
Write-Host "  ssh -p $Port -i `$env:USERPROFILE\.ssh\cslvpn root@$Server `"echo ok`""
Write-Step "при первом подключении подтвердите новый отпечаток (yes)"
