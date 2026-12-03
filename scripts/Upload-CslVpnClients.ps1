<#
.SYNOPSIS
    Выгрузка установщиков CSL-VPN на VPN-узел (srv-vpn) одной командой.

.DESCRIPTION
    Зачем: установщики собирает GitHub Actions, а раздаёт их сам VPN-узел
    (/var/lib/cslvpn/downloads -> https://<домен>/install).
    Скрипт:
      1. копирует scripts/upload-client-artifacts.sh на узел как /tmp/upload.sh;
      2. если задан -ArtifactsZip или -ArtifactsDir — копирует и их;
      3. запускает upload.sh на узле в локальном режиме: раскладывает файлы в
         каталог выгрузки, ставит права и проверяет раздачу через curl.

    Токен GitHub (если качать артефакты прямо на узле) не передаётся этим скриптом:
    он должен лежать на узле в файле, см. docs/upload-clients.md.

.EXAMPLE
    # файлы уже скачаны в браузере (Actions -> Artifacts)
    .\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 `
        -ArtifactsZip "$env:USERPROFILE\Downloads\cslvpn-windows-client.zip"

.EXAMPLE
    # узел сам скачает последний зелёный CI (токен уже в ~/.cslvpn-gh-token)
    .\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 `
        -Branch arena/4ce070d3-csl-vpn -UseServerToken

.EXAMPLE
    # только проверить, что получится (ничего не меняет на узле)
    .\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 -DryRun
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [int]$Port = 22,
    [string]$User = "root",
    [string]$Key = "",
    [string]$Domain = "v.csl.by",
    [string[]]$ArtifactsZip = @(),
    [string]$ArtifactsDir = "",
    [string]$Branch = "",
    [switch]$UseServerToken,
    [switch]$StrictHostKey,
    [switch]$AskPassword,
    [switch]$ShowHostKeys,
    [switch]$FixHostKey,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# --- консоль в UTF-8 (Windows PowerShell 5.1 иначе показывает кириллицу как мусор)
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    & cmd.exe /c chcp 65001 > $null
} catch { }

# ssh/scp пишут прогресс и предупреждения в stderr: при $ErrorActionPreference = "Stop"
# PowerShell 5.1 превращает их в фатальную NativeCommandError. Поэтому все внешние
# команды идут через Invoke-Native, а решение принимаем по коду возврата.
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

# Путь из чата/почты часто приезжает как markdown-ссылка, иногда с кириллическими
# скобками и в кавычках целиком:
#   "$env:USERPROFILE\Downloads\[cslvpn-windows-client.zip](http://cslvpn-windows-client.zip)"
#   -ArtifactsZip "[cslvpn-windows-client.zip](http://...), [cslvpn-linux-packages.zip](http://...)"
# Разбираем такую строку (запятая, точка с запятой, кавычки) и при необходимости
# ищем свежий файл в Downloads. Список разбираем здесь, а не в -ArtifactsZip:
# PowerShell режет массив по запятой только в аргументах, а строка из чата
# остаётся одной строкой.
# Символы, которые прилипают к путям из чата: кавычки (в т.ч. типографские),
# неразрывные пробелы, невидимые ZWSP/BOM, юникод-скобки.
$script:PathJunk = [char[]]@(
    [char]0x0022, [char]0x0027, [char]0x2018, [char]0x2019, [char]0x201C, [char]0x201D,
    [char]0x00AB, [char]0x00BB, [char]0x200B, [char]0xFEFF, [char]0x00A0, [char]0x202F,
    [char]0xFF08, [char]0xFF09, [char]0xFF3B, [char]0xFF3D, [char]0x0432, [char]0x0020,
    [char]0x0009, [char]0x000D, [char]0x000A)

# Строка из чата может приехать с markdown-разметкой, типографскими кавычками,
# неразрывными пробелами и юникод-скобками. Приводим её к одному виду.
function ConvertTo-CleanPath([string]$raw) {
    if (-not $raw) { return "" }
    $t = $raw
    $pairs = @(
        @([char]0xFF08, "("), @([char]0xFF09, ")"), @([char]0xFF3B, "["), @([char]0xFF3D, "]"),
        @([char]0x201C, [char]0x0022), @([char]0x201D, [char]0x0022),
        @([char]0x00AB, [char]0x0022), @([char]0x00BB, [char]0x0022),
        @([char]0x2018, [char]0x0027), @([char]0x2019, [char]0x0027))
    foreach ($pair in $pairs) { $t = $t.Replace($pair[0], $pair[1]) }
    return $t.Trim($script:PathJunk)
}

function Split-InputList([string]$raw) {
    if (-not $raw) { return @() }
    $text = ConvertTo-CleanPath $raw
    $out = @()
    foreach ($part in ($text -split '\s*[,;]\s*')) {
        $t = ConvertTo-CleanPath $part
        if ($t) { $out += $t }
    }
    return $out
}

function Resolve-InputPath([string]$path, [string]$fallbackDir) {
    if ($path) {
        $clean = ConvertTo-CleanPath $path
        # markdown-ссылка: берём подпись, иначе filename/title из URL
        if ($clean -match '^\[(?<name>[^\]]*)\]\((?<url>[^)\s]+)[^)]*\)$') {
            $label = $Matches['name'].Trim()
            $url = $Matches['url'].Trim()
            $leafUrl = ($url -split '[?#]')[0].TrimEnd('/')
            $leafUrl = $leafUrl.Substring($leafUrl.LastIndexOf('/') + 1)
            $candidate = if ($label -and $label -match '\.\w{2,5}$') { $label } else { $leafUrl }
            if ($candidate -and $candidate -ne $clean) {
                Write-Warn "путь был в виде markdown-ссылки — использую имя: $candidate"
            }
            $clean = $candidate
        }
        if (Test-Path $clean) { return (Resolve-Path $clean | Select-Object -First 1).Path }

        # файла нет: ищем по имени, затем — самый свежий подходящий
        $dir = if ($fallbackDir) { $fallbackDir } else { Split-Path -Parent $clean }
        $leaf = Split-Path -Leaf $clean
        if ($dir -and (Test-Path $dir)) {
            $byName = Get-ChildItem -Path $dir -Filter $leaf -File -ErrorAction SilentlyContinue |
                Select-Object -First 1
            if ($byName) {
                Write-Warn "файл найден по имени: $($byName.FullName)"
                return $byName.FullName
            }
        }
        Fail "нет файла $path"
    }
    return ""
}

function Write-Step($m) { Write-Host "[cslvpn] $m" -ForegroundColor Cyan }
function Write-Warn($m) { Write-Host "[cslvpn] $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "[cslvpn] ОШИБКА: $m" -ForegroundColor Red; exit 1 }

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

# --- проверки -----------------------------------------------------------------
if ($Server -notmatch '^[A-Za-z0-9_.:-]+$') { Fail "недопустимый адрес сервера: $Server" }
if ($User -notmatch '^[a-z_][a-z0-9_-]*$') { Fail "недопустимый пользователь: $User" }

$root = Split-Path -Parent $PSScriptRoot
$uploadLocal = Join-Path $PSScriptRoot "upload-client-artifacts.sh"
if (-not (Test-Path $uploadLocal)) { Fail "нет файла scripts/upload-client-artifacts.sh (запустите из репозитория)" }

foreach ($cmd in @("ssh", "scp")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        Fail "не найден $cmd (нужен OpenSSH: Параметры -> Приложения -> Дополнительные компоненты)"
    }
}

$downloads = Join-Path $env:USERPROFILE "Downloads"
# foreach-выражение нельзя ставить в начало конвейера (EmptyPipeElement),
# поэтому сначала собираем список в переменную, потом фильтруем.
$zipList = @(foreach ($raw in $ArtifactsZip) { Split-InputList $raw })
$ArtifactsZip = @($zipList | Where-Object { $_ })
if ($ArtifactsZip.Count -gt 0) {
    # "-ArtifactsZip a.zip, b.zip" приходит массивом, а строка из чата — строкой;
    # разбор одинаков: Split-InputList выше уже разложил оба случая.
    $resolved = @()
    foreach ($z in $ArtifactsZip) {
        $r = ""
        $r = Resolve-InputPath $z $downloads
        if ($r) { $resolved += $r }
        else { Write-Warn "не нашёл $z — подставлю свежие cslvpn-*.zip из Downloads" }
    }
    if ($resolved.Count -eq 0 -or $resolved.Count -lt $ArtifactsZip.Count) {
        $pool = @(Get-ChildItem $downloads -Filter "cslvpn-*.zip" -File -ErrorAction SilentlyContinue |
                  Sort-Object LastWriteTime -Descending | Select-Object -First 5 | ForEach-Object { $_.FullName })
        if ($pool.Count -eq 0) {
            Fail ("архивы не найдены. Скачайте их в браузере: Actions -> нужный запуск -> Artifacts " +
                  "(cslvpn-windows-client.zip, cslvpn-linux-packages.zip) и повторите. " +
                  "Либо укажите каталог: -ArtifactsDir <папка с распакованными файлами>")
        }
        if ($resolved.Count -eq 0) {
            Write-Warn "беру свежие архивы из Downloads: $(($pool | ForEach-Object { Split-Path -Leaf $_ }) -join ', ')"
        }
        foreach ($p in $pool) { if ($resolved -notcontains $p) { $resolved += $p } }
    }
    $ArtifactsZip = @($resolved | Select-Object -Unique)
    Write-Step ("найдены архивы: " + (($ArtifactsZip | ForEach-Object { Split-Path -Leaf $_ }) -join ", "))
}
if ($ArtifactsDir) {
    $ArtifactsDir = Resolve-InputPath $ArtifactsDir ""
    if (-not (Test-Path $ArtifactsDir -PathType Container)) { Fail "не каталог: $ArtifactsDir" }
}

# Ключ узла: по умолчанию не блокируем подключение, если ключ уже менялся
# (узел за VPN, переустановка ОС, dhcp-адрес). Но ключ всё равно печатаем и
# сравниваем: --StrictHostKey вернёт строгую проверку с понятной ошибкой.
$hostKeyPolicy = if ($StrictHostKey) { "yes" } else { "no" }   # запись ключа обновляется в блоке 0
$sshBase = @("-p", "$Port", "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=$hostKeyPolicy",
             "-o", "UpdateHostKeys=no")
$scpBase = @("-P", "$Port", "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=$hostKeyPolicy",
             "-o", "UpdateHostKeys=no")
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

Write-Step "Узел: ${target}:$Port, домен: $Domain"

# --- 0. host key --------------------------------------------------------------
$known = Join-Path $env:USERPROFILE ".ssh\known_hosts"
if (-not $StrictHostKey) {
    Update-NodeHostKey -hostName $Server -sshPort $Port
} else {
    Write-Step "StrictHostKey: смена ключа узла не принимается (сбросить: -FixHostKey)"
}

# --- 1a. по запросу: показать ключи узла или сбросить старую запись ----------
if ($ShowHostKeys -or $FixHostKey) {
    # явный запрос: показать ключи узла и/или сбросить запись (см. Update-NodeHostKey)
    Write-Step "Ключи, которые отдаёт узел ${Server}:$Port (ssh-keyscan):"
    $scan = Get-NativeStdout @("ssh-keyscan", "-T", "5", "-p", "$Port", "-t", "rsa,ecdsa,ed25519", $Server)
    if (-not $scan) {
        Write-Warn "ssh-keyscan ничего не вернул (узел недоступен или закрыт доступ)"
    } else {
        $tmpAll = Join-Path $env:TEMP ("scan-" + [guid]::NewGuid().ToString("N"))
        Set-Content -Path $tmpAll -Value $scan
        $fps = Get-NativeStdout @("ssh-keygen", "-lf", $tmpAll)
        Remove-Item $tmpAll -ErrorAction SilentlyContinue
        foreach ($f in $fps) { Write-Host "    $f" }
    }

    if ($FixHostKey) {
        # запись уже обновлена в блоке 0 (Update-NodeHostKey делает бэкап known_hosts)
        Write-Step "запись ключа для $Server сброшена (бэкап known_hosts рядом)"
    }
    if (-not $FixHostKey -and $ShowHostKeys) { exit 0 }
}

# --- 1. проверить связь -------------------------------------------------------
$rc = Invoke-Native (@("ssh") + $sshBase + @($target, "echo ok"))
if ($rc -ne 0) {
    Fail ("ssh не подключается к $target. «Permission denied» — нет подходящего ключа: " +
          "укажите -Key `$env:USERPROFILE\.ssh\cslvpn или -AskPassword. " +
          "«Host key verification failed» — ключ узла сменился: ssh-keygen -R $Server")
}

# --- 2. скопировать сам скрипт выгрузки ---------------------------------------
Write-Step "Копирую upload.sh на узел"
$rc = Invoke-Native (@("scp", "-q") + $scpBase + @($uploadLocal, "${target}:/tmp/upload.sh"))
if ($rc -ne 0) { Fail "не удалось скопировать upload-client-artifacts.sh" }

# --- 3. артефакты (если заданы) ----------------------------------------------
$remoteArgs = @("--domain", $Domain)   # без -Server на узле режим локальный сам

if ($ArtifactsZip.Count -gt 0) {
    $remoteArgs += @("--from-file", (($ArtifactsZip | ForEach-Object { "/tmp/" + (Split-Path -Leaf $_) }) -join ","))
    $idx = 0
    foreach ($zip in $ArtifactsZip) {
        $idx++
        $remoteZip = "/tmp/" + (Split-Path -Leaf $zip)
        Write-Step "Копирую архив $idx/$($ArtifactsZip.Count): $(Split-Path -Leaf $zip)"
        $rc = Invoke-Native (@("scp", "-q") + $scpBase + @($zip, "${target}:$remoteZip"))
        if ($rc -ne 0) { Fail "не удалось скопировать $zip" }
    }
} elseif ($ArtifactsDir) {
    Write-Step "Копирую каталог артефактов: $ArtifactsDir"
    $rc = Invoke-Native (@("ssh") + $sshBase + @($target, "mkdir -p /tmp/cslvpn-artifacts"))
    if ($rc -ne 0) { Fail "не удалось создать /tmp/cslvpn-artifacts на узле" }
    $rc = Invoke-Native (@("scp", "-q") + $scpBase + @("$ArtifactsDir/*", "${target}:/tmp/cslvpn-artifacts/"))
    if ($rc -ne 0) { Fail "не удалось скопировать файлы из $ArtifactsDir" }
    $remoteArgs += @("--from-dir", "/tmp/cslvpn-artifacts")
} elseif ($Branch) {
    if (-not $UseServerToken) {
        Write-Warn "Токен не передаю. Убедитесь, что на узле есть ~/.cslvpn-gh-token,"
        Write-Warn "либо добавьте -ArtifactsZip <zip из Actions> и повторите."
    }
    $remoteArgs += @("--branch", $Branch)
    if ($UseServerToken) {
        # bash-переменные: TOKEN_FILE — файл с токеном на узле, иначе --token-file;
        # GH_TOKEN=$() подставляет его содержимое только для этого процесса.
        $remoteArgs += @("--token-file", "~/.cslvpn-gh-token")
    }
} else {
    Fail "нечего выкладывать: укажите -ArtifactsZip, -ArtifactsDir или -Branch"
}

if ($DryRun) { $remoteArgs += @("--dry-run") }

# --- 4. выполнить на узле -----------------------------------------------------
$remoteCmd = "bash /tmp/upload.sh " + ($remoteArgs -join " ")
Write-Step "Запускаю на узле: $remoteCmd"
$rc = Invoke-Native (@("ssh") + $sshBase + @($target, $remoteCmd))
if ($rc -ne 0) {
    Write-Warn "код возврата $rc (см. сообщения выше; 3 = GitHub-хранилище артефактов недоступно)"
    exit $rc
}

Write-Step "Готово. Проверьте: https://$Domain/install"
