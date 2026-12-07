# Disposable GitHub-hosted Windows runner ONLY. Generated keys are test data.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or -not $env:RUNNER_TEMP) { throw 'Disposable GitHub runner only' }
$wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$wireguard = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
if (-not (Test-Path $wg) -or -not (Test-Path $wireguard)) { throw 'WireGuard test dependency missing' }
$names = @('csl-ciwga', 'csl-ciwgb')
$interfaces = @((& $wg show interfaces) -split '\s+')
if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate test interfaces' }
foreach ($name in $names) {
    if ((Get-Service -Name ('WireGuardTunnel$' + $name) -ErrorAction SilentlyContinue) -or ($name -in $interfaces)) {
        throw 'Refusing to use an existing tunnel name'
    }
}
# Ensure the test ports are free; runner isolation is still required.
$ports = @()
try {
    foreach ($port in @(51888, 51889)) {
        $ep = [Net.IPEndPoint]::new([Net.IPAddress]::Any, $port)
        $ports += [Net.Sockets.UdpClient]::new($ep)
    }
} finally { foreach ($socket in $ports) { $socket.Dispose() } }
$dir = Join-Path $env:RUNNER_TEMP ('cslwg-ci-' + [guid]::NewGuid().ToString('N'))
$attempted = @()
$createdAlias = $false
$createdRoute = $false
function Invoke-Tunnel([string]$action, [string]$target) {
    $p = Start-Process -FilePath $wireguard -ArgumentList @($action, ('"' + $target + '"')) -PassThru
    if (-not $p.WaitForExit(45000)) {
        try { $p.Kill() } catch { }
        throw 'WireGuard CI helper timed out'
    }
    if ($p.ExitCode -ne 0) { throw 'WireGuard CI helper failed' }
}
try {
    New-Item -ItemType Directory -Path $dir | Out-Null
    $privateA = (& $wg genkey).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate test key A' }
    $publicA = ($privateA | & $wg pubkey).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Could not derive test key A' }
    $privateB = (& $wg genkey).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate test key B' }
    $publicB = ($privateB | & $wg pubkey).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Could not derive test key B' }
    $a = @"
[Interface]
PrivateKey = $privateA
Address = 10.239.253.17/32
ListenPort = 51888
[Peer]
PublicKey = $publicB
AllowedIPs = 10.239.253.18/32
Endpoint = 127.0.0.1:51889
"@
    $b = @"
[Interface]
PrivateKey = $privateB
Address = 10.239.253.18/32
ListenPort = 51889
[Peer]
PublicKey = $publicA
AllowedIPs = 10.239.253.17/32
Endpoint = 127.0.0.1:51888
"@
    $utf8 = [Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText((Join-Path $dir 'csl-ciwga.conf'), $a, $utf8)
    [IO.File]::WriteAllText((Join-Path $dir 'csl-ciwgb.conf'), $b, $utf8)
    foreach ($name in $names) {
        $attempted += $name
        Invoke-Tunnel '/installtunnelservice' (Join-Path $dir ($name + '.conf'))
        $service = Get-Service -Name ('WireGuardTunnel$' + $name)
        $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(45))
    }
    python scripts/smoke-wireguard-loopback.py $publicB $publicA
    if ($LASTEXITCODE -ne 0) { throw 'Loopback handshake smoke failed' }
    # Replace A with the real automatically selected test tunnel. The public
    # candidate uses a TEST-NET address routed to loopback, never the Internet.
    Invoke-Tunnel '/uninstalltunnelservice' 'csl-ciwga'
    $loopback = Get-NetIPInterface -InterfaceIndex 1 -AddressFamily IPv4 -ErrorAction Stop
    if (Get-NetIPAddress -IPAddress '10.239.254.1' -ErrorAction SilentlyContinue) { throw 'CI alias already exists' }
    if (Get-NetRoute -DestinationPrefix '192.0.2.1/32' -ErrorAction SilentlyContinue) { throw 'CI route already exists' }
    # Mark intent before the call: a failed cmdlet can still leave side effects.
    $createdAlias = $true
    New-NetIPAddress -InterfaceIndex $loopback.InterfaceIndex -IPAddress '10.239.254.1' -PrefixLength 32 -SkipAsSource $true -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
    $createdRoute = $true
    New-NetRoute -InterfaceIndex $loopback.InterfaceIndex -DestinationPrefix '192.0.2.1/32' -NextHop '0.0.0.0' -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
    python scripts/smoke-wireguard-auto.py (Join-Path $dir 'csl-ciwga.conf')
    if ($LASTEXITCODE -ne 0) { throw 'Automatic office selection smoke failed' }
} finally {
    $cleanupFailed = $false
    foreach ($name in $attempted) {
        if (Get-Service -Name ('WireGuardTunnel$' + $name) -ErrorAction SilentlyContinue) {
            try { Invoke-Tunnel '/uninstalltunnelservice' $name } catch { $cleanupFailed = $true }
        }
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $remaining = @()
        foreach ($name in $attempted) {
            if (Get-Service -Name ('WireGuardTunnel$' + $name) -ErrorAction SilentlyContinue) { $remaining += $name }
        }
        if ($remaining.Count -eq 0) { break }
        [Threading.Thread]::Sleep(200)
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($remaining.Count -ne 0) { $cleanupFailed = $true }
    $interfaces = @((& $wg show interfaces) -split '\s+')
    if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true }
    foreach ($name in $attempted) { if ($name -in $interfaces) { $cleanupFailed = $true } }
    # Retain test files on uncertain cleanup; the disposable VM will be destroyed.
    if ($createdRoute) {
        if (Get-NetRoute -DestinationPrefix '192.0.2.1/32' -InterfaceIndex 1 -ErrorAction SilentlyContinue) {
            try { Remove-NetRoute -DestinationPrefix '192.0.2.1/32' -InterfaceIndex 1 -Confirm:$false -ErrorAction Stop } catch { $cleanupFailed = $true }
        }
        if (Get-NetRoute -DestinationPrefix '192.0.2.1/32' -InterfaceIndex 1 -ErrorAction SilentlyContinue) { $cleanupFailed = $true }
    }
    if ($createdAlias) {
        if (Get-NetIPAddress -IPAddress '10.239.254.1' -InterfaceIndex 1 -ErrorAction SilentlyContinue) {
            try { Remove-NetIPAddress -IPAddress '10.239.254.1' -InterfaceIndex 1 -Confirm:$false -ErrorAction Stop } catch { $cleanupFailed = $true }
        }
        if (Get-NetIPAddress -IPAddress '10.239.254.1' -InterfaceIndex 1 -ErrorAction SilentlyContinue) { $cleanupFailed = $true }
    }
    if ($cleanupFailed) { throw 'CI test tunnel or network cleanup could not be confirmed' }
    if (Test-Path $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    if (Test-Path $dir) { throw 'CI test configuration cleanup failed' }
}
