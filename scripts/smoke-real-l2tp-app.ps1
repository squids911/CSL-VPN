# Disposable CI VM only; fake profiles against loopback, no live VPN server.
$ErrorActionPreference = 'Stop'
$name = 'CslVpnClient'
$key = 'HKLM:\SOFTWARE\CSL\VPN-Service\L2tpApplicationCIOnly'
if ((Get-Service $name -ErrorAction SilentlyContinue) -or (Test-Path $key)) { throw 'Refusing existing service or CI key' }
$exe = (Resolve-Path 'packaging/windows/CSL-VPN-Service.exe').Path
try {
    New-Service -Name $name -BinaryPathName ('"' + $exe + '" --ci-l2tp-app') -StartupType Manual | Out-Null
    Start-Service -Name $name
    (Get-Service $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(40))
    python ./scripts/smoke_service_l2tp_app.py
    if ($LASTEXITCODE -ne 0) { throw 'L2TP application IPC smoke failed' }
    & sc.exe stop $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not request CI service stop' }
    (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
    if ((Get-ItemProperty -LiteralPath $key -Name StoppedCleanly).StoppedCleanly -ne 1) { throw 'RAS application shutdown was not clean' }
} finally {
    $svc = Get-Service $name -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') {
            # Stop-Service waits indefinitely if fail-closed RAS cleanup is
            # unresolved. This is a disposable CI VM: bound the wait, report
            # the failure and leave the service for VM disposal; do not kill
            # the owner or delete its journal to manufacture a passing test.
            & sc.exe stop $name | Out-Null
            try { (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) }
            catch { Write-Warning 'CI service remains running: RAS cleanup not confirmed' }
        }
        if ((Get-Service $name -ErrorAction SilentlyContinue).Status -eq 'Stopped') {
            & sc.exe delete $name | Out-Null
        }
    }
    # The journal is a child of the CI key. Do not delete it while the owner
    # is still running: VM disposal handles an unresolved cleanup safely.
    $remaining = Get-Service $name -ErrorAction SilentlyContinue
    $clean = (Get-ItemProperty -LiteralPath $key -Name StoppedCleanly -ErrorAction SilentlyContinue).StoppedCleanly
    if ((-not $remaining -or $remaining.Status -eq 'Stopped') -and $clean -eq 1) {
        Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
    }
}
