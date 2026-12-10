# Disposable, synthetic dependency fixtures only. No installer is executed.
$ErrorActionPreference = 'Stop'
$fixture = Join-Path $env:RUNNER_TEMP ('cslvpn-deps-test-' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $fixture) { throw 'Fixture path unexpectedly exists' }
try {
    $scripts = Join-Path $fixture 'scripts'
    $pkg = Join-Path $fixture 'packaging/windows'
    $redist = Join-Path $pkg 'redist'
    New-Item -ItemType Directory -Path $scripts, $redist -Force | Out-Null
    $script = Join-Path $scripts 'build-client-windows.ps1'
    Copy-Item -LiteralPath 'scripts/build-client-windows.ps1' -Destination $script
    # Сборка берёт версию из кода клиента — helper нужен и в фикстуре.
    Copy-Item -LiteralPath 'scripts/bump-version.py' -Destination $scripts
    $wg = Join-Path $redist 'fake-wireguard.msi'
    [IO.File]::WriteAllText($wg, 'synthetic-wireguard')
    $manifest = @{dependencies = @{
        'WireGuard' = @{file='fake-wireguard.msi'; sha256=(Get-FileHash -LiteralPath $wg -Algorithm SHA256).Hash.ToLowerInvariant()}
    }}
    $json = Join-Path $pkg 'deps.json'
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $json -Encoding utf8
    function Invoke-Check {
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            # Вывод сохраняем: при отказе он объясняет причину, а не только «rejected».
            $global:LastCheckOutput = & pwsh -NoLogo -NoProfile -NonInteractive -File $script -SkipDeps -RequireDeps -CheckDepsOnly 2>&1
            return $LASTEXITCODE
        } finally { $ErrorActionPreference = $previous }
    }
    if ((Invoke-Check) -ne 0) {
        $tail = ($global:LastCheckOutput | Select-Object -Last 8) -join ' | '
        throw "Valid synthetic dependencies were rejected: $tail"
    }
    [IO.File]::WriteAllText($wg, 'tampered')
    if ((Invoke-Check) -eq 0) { throw 'Tampered dependency was accepted' }
    Remove-Item -LiteralPath $wg
    if ((Invoke-Check) -eq 0) { throw 'Missing required dependency was accepted' }
    $manifest.dependencies.Remove('WireGuard')
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $json -Encoding utf8
    if ((Invoke-Check) -eq 0) { throw 'Incomplete dependency manifest was accepted' }
    Write-Host 'Synthetic Windows dependency integrity checks: OK; no installer was executed'
} finally {
    if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
}
# Expected negative child tests leave LASTEXITCODE nonzero; GitHub's pwsh
# wrapper otherwise treats a passing smoke step as failed.
$global:LASTEXITCODE = 0
