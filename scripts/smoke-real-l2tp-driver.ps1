# Disposable CI VM only; fake credentials and loopback target, no real VPN server.
$ErrorActionPreference = 'Stop'
$name = 'CslVpnClient'
$key = 'HKLM:\SOFTWARE\CSL\VPN-Service\L2tpDriverCIOnly'
if ((Get-Service $name -ErrorAction SilentlyContinue) -or (Test-Path $key)) { throw 'Refusing existing service or CI key' }
$exe = (Resolve-Path 'packaging/windows/CSL-VPN-Service.exe').Path
try {
    New-Service -Name $name -BinaryPathName ('"' + $exe + '" --ci-l2tp-driver') -StartupType Manual | Out-Null
    Start-Service -Name $name
    (Get-Service $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(40))
    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    $result = $null
    while ([DateTime]::UtcNow -lt $deadline) {
        $result = (Get-ItemProperty -LiteralPath $key -Name Result -ErrorAction SilentlyContinue).Result
        if ($result) { break }
        if ((Get-Service $name).Status -eq 'Stopped') { throw 'L2TP driver test service stopped before result' }
        Start-Sleep -Milliseconds 500
    }
    if ($result -ne 'ok') { throw ('L2TP driver lifecycle failed: ' + $result) }
    Stop-Service $name
    (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    Write-Host 'LocalSystem real RAS profile, journaled dial cancellation and cleanup: OK (no VPN handshake)'
} finally {
    $svc = Get-Service $name -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') { Stop-Service $name -Force -ErrorAction SilentlyContinue }
        & sc.exe delete $name | Out-Null
    }
    Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
}
