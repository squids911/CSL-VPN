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
    if ($cleanupFailed) { throw 'CI test tunnel cleanup could not be confirmed' }
    if (Test-Path $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    if (Test-Path $dir) { throw 'CI test configuration cleanup failed' }
}
