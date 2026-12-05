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
    Stop-Service $name
    (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
    if ((Get-ItemProperty -LiteralPath $key -Name StoppedCleanly).StoppedCleanly -ne 1) { throw 'RAS application shutdown was not clean' }
} finally {
    $svc = Get-Service $name -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') { Stop-Service $name -Force -ErrorAction SilentlyContinue }
        & sc.exe delete $name | Out-Null
    }
    Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
}
