# SCM lifecycle check only. No network or user profile is touched.
$ErrorActionPreference = "Stop"
$name = "CslVpnClient"
$exe = (Resolve-Path "packaging/windows/CSL-VPN-Service/CSL-VPN-Service.exe").Path
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Test service already exists" }
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\Preferences') { throw "Refusing to overwrite existing service preferences" }
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\CoreCIOnly') { throw "Refusing to overwrite existing service core test profile" }
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\EnrollmentCoreCIOnly') { throw "Refusing to overwrite existing test journal" }
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\Profile') { throw "Refusing to overwrite managed service profile" }
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\Enrollment') { throw "Refusing to overwrite managed enrollment journal" }
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\TunnelCoreCIOnly') { throw "Refusing to overwrite simulated tunnel profile" }
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\TunnelEnrollmentCIOnly') { throw "Refusing to overwrite simulated tunnel enrollment" }
$wgCiKey = 'HKLM:\SOFTWARE\CSL\VPN-Service\WireGuardStorageCIOnly'
$wgCiDir = Join-Path $env:SystemRoot 'System32\config\systemprofile\CSL-VPN-Tunnels'
if (Test-Path -LiteralPath $wgCiKey) { throw 'Refusing to overwrite WireGuard CI result' }
if (Test-Path -LiteralPath $wgCiDir) { throw 'Refusing to overwrite existing WireGuard storage' }
$stateDir = Join-Path $env:ProgramData "CSL-VPN"
$stateFile = Join-Path $stateDir "client.json"
if (Test-Path -LiteralPath $stateFile) { throw "Refusing to overwrite an existing client profile" }
$madeDir = -not (Test-Path -LiteralPath $stateDir)
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$fixture = '{"server":"http://127.0.0.1:1","auto_connect":true,"notifications":true,"minimize_to_tray":false,"networks":{"test":{"slug":"test","name":"Test","member_id":1,"agent_token":"fake-service-secret","vpn_ip":"10.93.0.4","protocol":"wireguard","network_cidr":"10.93.0.0/24","configs":{"wireguard":{"config":"private-fake"},"wireguard-exit":{"config":"private-fake-exit"}},"auto_connect":true}}}'
Set-Content -LiteralPath $stateFile -Value $fixture -Encoding utf8NoBOM
$serverProc = $null
$ciUser = $null
$ciUserCreated = $false
$leaseHolder = $null
$leaseFile = Join-Path ([IO.Path]::GetTempPath()) ("cslvpn-core-lease-" + [guid]::NewGuid().ToString() + ".txt")
$portFile = Join-Path ([IO.Path]::GetTempPath()) ("cslvpn-service-fixture-" + [guid]::NewGuid().ToString() + ".txt")
try {
    # Real HTTP on loopback, never the public server. Two successes then one
    # failure exercises both paths through the LocalSystem service.
    $python = (Get-Command python).Source
    $serverProc = Start-Process -FilePath $python -ArgumentList @('scripts/smoke_service_http_fixture.py', $portFile) -NoNewWindow -PassThru
    for ($i = 0; $i -lt 100 -and -not (Test-Path -LiteralPath $portFile); $i++) {
        if ($serverProc.HasExited) { throw "Loopback fixture exited unexpectedly" }
        Start-Sleep -Milliseconds 100
    }
    if (-not (Test-Path -LiteralPath $portFile)) { throw "Loopback fixture did not start" }
    $port = [int](Get-Content -LiteralPath $portFile -Raw)
    if ($port -lt 1 -or $port -gt 65535) { throw "Invalid loopback fixture port" }
    $fixture = $fixture.Replace('"server":"http://127.0.0.1:1"', ('"server":"http://127.0.0.1:' + $port + '"'))
    Set-Content -LiteralPath $stateFile -Value $fixture -Encoding utf8NoBOM
    python scripts/smoke_local_owner.py
    if ($LASTEXITCODE -ne 0) { throw "Local GUI/CLI ownership check failed" }
    python scripts/smoke_profile_store.py
    if ($LASTEXITCODE -ne 0) { throw "Protected profile storage check failed" }
    New-Service -Name $name -DisplayName "CSL-VPN CI service" -BinaryPathName ('"' + $exe + '"') -StartupType Automatic | Out-Null
    $entry = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($entry.StartMode -ne "Auto" -or $entry.StartName -notin @("LocalSystem", ".\LocalSystem")) { throw "Wrong service startup or account" }
    python scripts/smoke_service_routing.py
    if ($LASTEXITCODE -ne 0) { throw "GUI or CLI failed closed while registered service stopped" }
    python scripts/smoke_service_gui.py --unavailable
    if ($LASTEXITCODE -ne 0) { throw "GUI failed to report stopped service" }
    python scripts/smoke_service_spoof.py
    if ($LASTEXITCODE -ne 0) { throw "Service spoof rejection failed" }
    # Broken legacy state must fail initialization before SCM reports RUNNING.
    # No preference value may be published from a partially read profile.
    Set-Content -LiteralPath $stateFile -Value '{"invalid":' -Encoding utf8NoBOM
    & sc.exe start $name | Out-Host
    (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    $failed = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($failed.ExitCode -ne 1064) { throw "Invalid profile did not produce initialization failure: $($failed.ExitCode)" }
    $reg = 'HKLM:\SOFTWARE\CSL\VPN-Service\Preferences'
    $stored = Get-ItemProperty -LiteralPath $reg -Name PreferencesV1 -ErrorAction SilentlyContinue
    if ($null -ne $stored) { throw "Failed migration published preferences" }
    # Valid JSON with a conflicting embedded slug must not be partially
    # imported or silently drop credentials either.
    Set-Content -LiteralPath $stateFile -Value '{"networks":{"test":{"slug":"other","agent_token":"must-not-be-imported"}}}' -Encoding utf8NoBOM
    & sc.exe start $name | Out-Host
    (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    $failed = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($failed.ExitCode -ne 1064) { throw "Invalid network identity was accepted at startup" }
    $stored = Get-ItemProperty -LiteralPath $reg -Name PreferencesV1 -ErrorAction SilentlyContinue
    if ($null -ne $stored) { throw "Invalid identity published preferences" }
    Set-Content -LiteralPath $stateFile -Value $fixture -Encoding utf8NoBOM
    Write-Host "Invalid startup profiles fail closed without publishing preferences: OK"
    foreach ($iteration in 1..2) {
        Start-Service -Name $name
        (Get-Service -Name $name).WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
        $entry = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if (-not $entry.ProcessId) { throw "Missing service process" }
        $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($entry.ProcessId)"
        $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid
        if ($owner.Sid -ne "S-1-5-18") { throw "Service is not running as LocalSystem" }
        python scripts/check_service_pipe.py $iteration
        if ($LASTEXITCODE -ne 0) { throw "Named pipe status query failed" }
        python scripts/smoke_service_gui.py
        if ($LASTEXITCODE -ne 0) { throw "GUI service health check failed" }
        if ((Get-Service -Name $name).Status -ne "Running") { throw "Service stopped when GUI closed" }
        Stop-Service -Name $name
        (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
    Write-Host "SCM lifecycle and LocalSystem account: OK; service is a lifecycle-only prototype"
    # A separate, explicitly CI-only profile and one core inside the service.
    # No normal GUI is running and no network operations are invoked.
    $profileHash = (Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash
    $coreBinaryPath = '"' + $exe + '" --ci-isolated-core'
    & sc.exe config $name binPath= $coreBinaryPath | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Could not configure isolated core test service" }
    # Existing core blocks service startup; service must never start a second one.
    $leaseHolder = Start-Process -FilePath $python -ArgumentList @('scripts/smoke_core_lease.py', '--hold', $leaseFile) -NoNewWindow -PassThru
    for ($i = 0; $i -lt 100 -and -not (Test-Path -LiteralPath $leaseFile); $i++) {
        if ($leaseHolder.HasExited) { throw "Core owner holder exited unexpectedly" }
        Start-Sleep -Milliseconds 100
    }
    if (-not (Test-Path -LiteralPath $leaseFile)) { throw "Core owner holder did not start" }
    python scripts/smoke_core_lease.py --blocked
    if ($LASTEXITCODE -ne 0) { throw "Second owner was not blocked" }
    & sc.exe start $name | Out-Host
    (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    $blocked = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($blocked.ExitCode -ne 1064) { throw "Service did not fail closed when core already owned" }
    Stop-Process -Id $leaseHolder.Id -Force
    $leaseHolder.WaitForExit()
    $leaseHolder = $null
    python scripts/smoke_core_lease.py --free
    if ($LASTEXITCODE -ne 0) { throw "Core owner lock was not released" }
    python scripts/smoke_service_core_gui.py --unavailable
    if ($LASTEXITCODE -ne 0) { throw "Service-only GUI did not fail closed" }
    # A genuine standard local account is a more representative test than a
    # restricted copy of the runner's elevated administrative token. It is
    # created only on the disposable runner and removed in the finally block.
    $ciUser = 'CSLci_' + [guid]::NewGuid().ToString('N').Substring(0, 10)
    $ciPassword = 'Aa1!' + [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
    $securePassword = ConvertTo-SecureString $ciPassword -AsPlainText -Force
    New-LocalUser -Name $ciUser -Password $securePassword -ErrorAction Stop | Out-Null
    $ciUserCreated = $true
    $env:CSLVPN_CI_USER = $ciUser
    $env:CSLVPN_CI_PASSWORD = $ciPassword
    $ciPassword = $null
    $securePassword = $null
    foreach ($iteration in 1..2) {
        Start-Service -Name $name
        (Get-Service -Name $name).WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
        python scripts/smoke_core_lease.py --blocked
        if ($LASTEXITCODE -ne 0) { throw "Service did not hold core owner lock" }
        python scripts/smoke_service_routing.py --available
        if ($LASTEXITCODE -ne 0) { throw "GUI or CLI did not route to service" }
        python scripts/check_service_pipe.py --core-only
        if ($LASTEXITCODE -ne 0) { throw "Isolated service core access control check failed" }
        if ($iteration -eq 1) {
            python scripts/smoke_service_cli_discovery.py
            if ($LASTEXITCODE -ne 0) { throw "Service CLI discovery failed" }
        }
        if ($iteration -eq 1) { python scripts/smoke_service_core_gui.py }
        else { python scripts/smoke_service_core_gui.py --restarted }
        if ($LASTEXITCODE -ne 0) { throw "Service-owned core GUI test failed" }
        if ($iteration -eq 2) {
            python scripts/smoke_service_enrollment.py
            if ($LASTEXITCODE -ne 0) { throw "Service enrollment IPC test failed" }
        }
        if ((Get-Service -Name $name).Status -ne "Running") { throw "Service stopped when service-only GUI closed" }
        Stop-Service -Name $name
        (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
    Start-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
    python scripts/smoke_service_enrollment.py --check
    if ($LASTEXITCODE -ne 0) { throw "Enrolled profile was not retained after service restart" }
    python scripts/smoke_service_removal.py
    if ($LASTEXITCODE -ne 0) { throw "Service GUI network removal failed" }
    Stop-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    Start-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
    python scripts/smoke_service_removal.py --check
    if ($LASTEXITCODE -ne 0) { throw "Service network removal did not persist" }
    Stop-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    # Exercise the explicitly experimental managed mode against fresh registry
    # keys in the disposable CI VM. It remains SYSTEM/admin-only and is not
    # installed by Setup; don't start any network or tunnel operations.
    $managedBinaryPath = '"' + $exe + '" --experimental-managed-core'
    & sc.exe config $name binPath= $managedBinaryPath | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Could not configure experimental managed mode" }
    foreach ($iteration in 1..2) {
        Start-Service -Name $name
        (Get-Service -Name $name).WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
        python scripts/check_service_pipe.py --managed-only
        if ($LASTEXITCODE -ne 0) { throw "Managed service mode access check failed" }
        Stop-Service -Name $name
        (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
    # Test only: a simulated tunnel driver exercises actual SCM, IPC and UI
    # without touching any VPN service, adapter, route, or network endpoint.
    $simulatedBinaryPath = '"' + $exe + '" --ci-simulated-tunnels'
    & sc.exe config $name binPath= $simulatedBinaryPath | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Could not configure tunnel simulation" }
    Start-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
    python scripts/smoke_service_tunnel_ipc.py
    if ($LASTEXITCODE -ne 0) { throw "Simulated service tunnel control failed" }
    Stop-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    Start-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
    python scripts/smoke_service_tunnel_ipc.py --restart
    if ($LASTEXITCODE -ne 0) { throw "Simulated auto-connect preference did not persist" }
    Stop-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    # LocalSystem DPAPI and protected directory, using a fake WireGuard command
    # so this check does not create an adapter, route or VPN tunnel.
    $storageBinaryPath = '"' + $exe + '" --ci-wireguard-storage'
    & sc.exe config $name binPath= $storageBinaryPath | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure WireGuard storage test' }
    try { Start-Service -Name $name -ErrorAction Stop } catch {
        $result = Get-ItemProperty -LiteralPath $wgCiKey -Name Result -ErrorAction SilentlyContinue
        throw ("WireGuard storage initialization failed: " + $result.Result)
    }
    (Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    $result = Get-ItemProperty -LiteralPath $wgCiKey -Name Result
    if ($result.Result -ne 'ok') { throw ("WireGuard storage test failed: " + $result.Result) }
    Stop-Service -Name $name
    (Get-Service -Name $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    $result = Get-ItemProperty -LiteralPath $wgCiKey -Name Result
    if ($result.Result -ne 'ok') { throw ("WireGuard storage cleanup failed: " + $result.Result) }
    if (@(Get-ChildItem -LiteralPath $wgCiDir -Force).Count -ne 0) { throw 'Encrypted test config remained' }
    Write-Host 'LocalSystem DPAPI, protected directory and WireGuard service identity: OK'
    if ((Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash -ne $profileHash) { throw "Legacy profile changed" }
    Write-Host "Isolated service-owned core and GUI persistence across service restart: OK"
} finally {
    Remove-Item Env:CSLVPN_CI_USER, Env:CSLVPN_CI_PASSWORD -ErrorAction SilentlyContinue
    if ($ciUserCreated) { Remove-LocalUser -Name $ciUser -ErrorAction SilentlyContinue }
    if ($leaseHolder -and -not $leaseHolder.HasExited) { Stop-Process -Id $leaseHolder.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $leaseFile -Force -ErrorAction SilentlyContinue
    if ($serverProc -and -not $serverProc.HasExited) { Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $portFile -Force -ErrorAction SilentlyContinue
    $s = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($s) {
        if ($s.Status -ne "Stopped") { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue }
        & sc.exe delete $name | Out-Null
    }
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\Preferences' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\CoreCIOnly' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\EnrollmentCoreCIOnly' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\Profile' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\Enrollment' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\TunnelCoreCIOnly' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\CSL\VPN-Service\TunnelEnrollmentCIOnly' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $wgCiKey -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $wgCiDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
    # -Recurse обязателен: без него Remove-Item на каталоге падает с NullReferenceException.
    if ($madeDir -and (Test-Path -LiteralPath $stateDir)) {
        Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
