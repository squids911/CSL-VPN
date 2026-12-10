<#
.SYNOPSIS
    Собрать установщик CSL-VPN и сразу выложить его в «Сборки клиента».

.DESCRIPTION
    Один запуск на вашем ПК закрывает весь путь: сборка Setup.exe, проверка
    версии, копирование на сервер и публикация страницы загрузки.

      1. (необязательно) поднимает номер через scripts/bump-version.py;
      2. собирает установщик: scripts/build-client-windows.ps1 -RequireDeps;
      3. сверяет версию сборки с кодом (bump-version.py --check);
      4. копирует Setup.exe на сервер по SSH и запускает там
         scripts/publish-client-build.sh (права, SHA-256, проверка 200);
      5. печатает ссылку для пользователей.

    Inno Setup и Python должны быть на машине: см. docs/build-client-windows.md.

.EXAMPLE
    .\scripts\Build-And-Publish.ps1 -Bump patch

.EXAMPLE
    # без поднятия версии (пересборка текущей)
    .\scripts\Build-And-Publish.ps1 -SkipBump
#>
param(
    [ValidateSet('none', 'patch', 'minor', 'major')]
    [string]$Bump = 'patch',
    [switch]$SkipBump,
    [string]$Server = '37.17.55.196',
    [string]$Port = '55777',
    [string]$User = 'root',
    [string]$Key = "",
    [string]$ServerUrl = 'https://v.csl.by'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

function Step([string]$Text) { Write-Host "==> $Text" -ForegroundColor Cyan }

Step "Каталог репозитория: $repo"

# --- 1. версия -------------------------------------------------------------
$bump = Join-Path $PSScriptRoot 'bump-version.py'
if (-not $SkipBump -and $Bump -ne 'none') {
    Step "Поднимаю версию ($Bump)"
    python $bump --bump $Bump
    if ($LASTEXITCODE -ne 0) { throw 'bump-version.py завершился с ошибкой' }
}
$version = (python $bump --print).Trim()
if (-not $version) { throw 'не удалось определить версию из кода клиента' }
Write-Host "Версия: $version"

# --- 2. сборка ------------------------------------------------------------
Step 'Сборка установщика (PyInstaller + Inno Setup)'
& (Join-Path $PSScriptRoot 'build-client-windows.ps1') -Version $version -ServerUrl $ServerUrl -RequireDeps
if ($LASTEXITCODE -ne 0) { throw 'сборка установщика завершилась с ошибкой' }

$setup = Get-ChildItem (Join-Path $repo 'packaging/windows/dist') -Filter "CSL-VPN-Setup-*.exe" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $setup) { throw 'Setup.exe не найден в packaging/windows/dist' }
if ($setup.Name -ne "CSL-VPN-Setup-$version.exe") {
    throw "собран $($setup.Name), а ожидался CSL-VPN-Setup-$version.exe"
}
$hash = (Get-FileHash -LiteralPath $setup.FullName -Algorithm SHA256).Hash.ToLower()
Write-Host ("Setup: {0}, {1:N1} МБ, SHA-256 {2}" -f $setup.Name, ($setup.Length / 1MB), $hash)

# --- 3. сверка версий -----------------------------------------------------
Step 'Сверка версий (код = сборка)'
python $bump --check
if ($LASTEXITCODE -ne 0) { throw 'версии в коде расходятся — публикация остановлена' }

# --- 4. публикация --------------------------------------------------------
Step "Выкладка на $Server ($Port)"
$publish = Join-Path $PSScriptRoot 'publish-client-build.sh'
if (-not (Test-Path -LiteralPath $publish)) { throw "нет $publish" }

# Скрипт выкладки — bash. На Windows он выполняется в WSL/Git Bash; поэтому
# копируем его на сервер и запускаем там же, тем же способом, что и CI.
$sshKeyArgs = @()
if ($Key) { $sshKeyArgs = @('-i', $Key) }

scp @sshKeyArgs -P $Port -o StrictHostKeyChecking=accept-new `
    $publish "${User}@${Server}:/tmp/publish-client-build.sh"
if ($LASTEXITCODE -ne 0) { throw 'не удалось скопировать скрипт выкладки' }

scp @sshKeyArgs -P $Port -o StrictHostKeyChecking=accept-new `
    $setup.FullName "${User}@${Server}:/tmp/$($setup.Name)"
if ($LASTEXITCODE -ne 0) { throw 'не удалось скопировать установщик' }

ssh @sshKeyArgs -p $Port -o StrictHostKeyChecking=accept-new `
    "${User}@${Server}" "bash /tmp/publish-client-build.sh /tmp/$($setup.Name)"
if ($LASTEXITCODE -ne 0) { throw 'выкладка на сервере завершилась с ошибкой' }

# --- 5. итог --------------------------------------------------------------
Step 'Готово'
Write-Host "Страница для пользователей: $ServerUrl/install"
Write-Host "Постоянная ссылка:         $ServerUrl/download/latest/windows-setup"
Write-Host "Раздел панели:             $ServerUrl/download"
Write-Host "SHA-256:                   $hash"
