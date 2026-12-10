# Disposable CI runner only: install actual WireGuard, create one test tunnel,
# simulate an abrupt service crash, recover the ownership journal, and remove it.
$ErrorActionPreference = 'Stop'
$name = 'CslVpnClient'
$key = 'HKLM:\SOFTWARE\CSL\VPN-Service\WireGuardRealCIOnly'
$journal = 'HKLM:\SOFTWARE\CSL\VPN-Service\WireGuardRealJournalCIOnly'
$dir = Join-Path $env:SystemRoot 'System32\config\systemprofile\CSL-VPN-Tunnels'
$wgExe = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path $key) -or (Test-Path $journal) -or (Test-Path $dir) -or (Test-Path $wgExe)) { throw 'Refusing to touch existing installation or tunnel data' }
$msi = (Resolve-Path 'packaging/windows/redist/wireguard-amd64.msi').Path
$exe = (Resolve-Path 'packaging/windows/CSL-VPN-Service/CSL-VPN-Service.exe').Path
try {
    $p = Start-Process msiexec.exe -ArgumentList @('/i', ('"' + $msi + '"'), '/qn', '/norestart') -Wait -PassThru
    if ($p.ExitCode -notin @(0, 3010)) { throw "WireGuard install failed: $($p.ExitCode)" }
    if (-not (Test-Path $wgExe)) { throw 'WireGuard executable missing' }
    New-Item -Path $key -Force | Out-Null
    New-ItemProperty -Path $key -Name CrashOnce -Value 1 -PropertyType DWord | Out-Null
    New-Service -Name $name -BinaryPathName ('"' + $exe + '" --ci-real-wireguard') -StartupType Manual | Out-Null
    try { Start-Service -Name $name -ErrorAction Stop } catch {
        $r = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        throw ("Real WireGuard service failed: " + $r.Result)
    }
    (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
    $r = Get-ItemProperty -LiteralPath $key
    if ($r.Result -ne 'ok' -or $r.CrashOnce -ne 0) { throw ("Real WireGuard startup failed: " + $r.Result) }
    $old = $r.TunnelName
    if ($old -notmatch '^cslv-[0-9a-f]{20}$') { throw 'Invalid test service name' }
    if (-not (Get-Service -Name ('WireGuardTunnel$' + $old) -ErrorAction SilentlyContinue)) { throw 'Crash unexpectedly removed test tunnel' }
    $oldSvc = Get-CimInstance Win32_Service -Filter ("Name='WireGuardTunnel$" + $old + "'")
    if ($oldSvc.StartMode -ne 'Manual') { throw 'Owned tunnel must not autostart independently of CSL-VPN' }
    try { Start-Service -Name $name -ErrorAction Stop } catch {
        $r = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        throw ("WireGuard recovery failed: " + $r.Result)
    }
    (Get-Service $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(90))
    $r = Get-ItemProperty -LiteralPath $key
    if ($r.Result -ne 'ok' -or $r.TunnelName -eq $old) { throw ("Real WireGuard recovery failed: " + $r.Result) }
    if (Get-Service -Name ('WireGuardTunnel$' + $old) -ErrorAction SilentlyContinue) { throw 'Old test service survived recovery' }
    if ((Get-Service -Name ('WireGuardTunnel$' + $r.TunnelName)).Status -ne 'Running') { throw 'New test WireGuard service not running' }
    Stop-Service $name
    (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
    $r = Get-ItemProperty -LiteralPath $key
    if ($r.Result -ne 'ok') { throw ("Tunnel teardown failed: " + $r.Result) }
    if (Get-Service -Name ('WireGuardTunnel$' + $r.TunnelName) -ErrorAction SilentlyContinue) { throw 'Test tunnel survived shutdown' }
    if (@(Get-ChildItem $dir -Force).Count -ne 0) { throw 'Encrypted configuration remained' }
    # The actual runtime and IPC control the same real adapter. Reboot is not
    # available here; restarting SCM tests the boot-time auto-connect path.
    & sc.exe config $name binPath= ('"' + $exe + '" --ci-real-wireguard-app') | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure real service application test' }
    Start-Service $name
    (Get-Service $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    python scripts/smoke_service_real_wireguard.py --disconnect
    if ($LASTEXITCODE -ne 0) { throw 'Real tunnel IPC test failed' }
    Stop-Service $name
    (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
    Start-Service $name
    (Get-Service $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    python scripts/smoke_service_real_wireguard.py
    if ($LASTEXITCODE -ne 0) { throw 'Real tunnel did not autoconnect on service restart' }
    Stop-Service $name
    (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
    if (@(Get-ChildItem $dir -Force).Count -ne 0) { throw 'Encrypted app config remained' }
    Write-Host 'Real WireGuard tunnel start, crash recovery and shutdown: OK (no peer/handshake tested)'
} finally {
    $service = Get-Service $name -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.Status -ne 'Stopped') { Stop-Service $name -Force -ErrorAction SilentlyContinue }
        & sc.exe delete $name | Out-Null
    }
    # Names were created solely in the disposable CI test, never on a user PC.
    $r = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
    foreach ($t in @($old, $r.TunnelName)) {
        if ($t -and $t -match '^cslv-[0-9a-f]{20}$' -and (Get-Service -Name ('WireGuardTunnel$' + $t) -ErrorAction SilentlyContinue)) {
            & $wgExe /uninstalltunnelservice $t | Out-Null
        }
    }
    Remove-Item $key, $journal, $dir -Recurse -Force -ErrorAction SilentlyContinue
}
