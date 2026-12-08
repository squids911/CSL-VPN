# Disposable Windows CI only; creates and deletes one all-user RAS profile.
$ErrorActionPreference = 'Stop'
$name = 'CslVpnClient'
$key = 'HKLM:\SOFTWARE\CSL\VPN-Service\L2tpProfileCIOnly'
$profile = 'cslv-' + ('c2' * 10)
if ((Get-Service $name -ErrorAction SilentlyContinue) -or (Test-Path $key)) { throw 'Refusing to touch existing service or data' }
if (Get-VpnConnection -Name $profile -AllUserConnection -ErrorAction SilentlyContinue) { throw 'Refusing to touch existing VPN profile' }
$exe = (Resolve-Path 'packaging/windows/CSL-VPN-Service.exe').Path
try {
    New-Service -Name $name -BinaryPathName ('"' + $exe + '" --ci-l2tp-profile') -StartupType Manual | Out-Null
    try { Start-Service -Name $name -ErrorAction Stop } catch {
        $result = Get-ItemProperty -LiteralPath $key -Name Result -ErrorAction SilentlyContinue
        # These CI-only fields are finite RAS API results and callback counts,
        # never credentials or profile text. Print also on startup failure.
        $trace = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if ($trace) {
            $trace.PSObject.Properties | Where-Object Name -Like 'RasTrace*' |
                Sort-Object Name | ForEach-Object { Write-Host ($_.Name + '=' + $_.Value) }
        }
        # Disposable CI runner only. Distinguish a missing/unhealthy WAN
        # miniport from an application-level RAS bug without collecting user
        # names, phonebook entries, network addresses or credentials.
        try {
            Get-PnpDevice -Class Net -PresentOnly -ErrorAction Stop |
                Where-Object { $_.FriendlyName -like 'WAN Miniport*' } |
                Sort-Object FriendlyName |
                ForEach-Object { Write-Host ('CI miniport: ' + $_.FriendlyName + ' status=' + $_.Status) }
            $rasman = Get-Service RasMan -ErrorAction Stop
            Write-Host ('CI RasMan status=' + $rasman.Status)
        } catch { Write-Warning 'CI WAN miniport diagnostics unavailable' }
        throw ('L2TP all-user profile test failed: ' + $result.Result)
    }
    (Get-Service $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(120))
    $result = Get-ItemProperty -LiteralPath $key -Name Result
    if ($result.Result -ne 'ok') { throw ('L2TP profile test failed: ' + $result.Result) }
    $acl = (Get-ItemProperty -LiteralPath $key -Name AclStatus).AclStatus
    if ($acl -notin @('secure', 'blocked')) { throw 'L2TP phonebook ACL check did not complete' }
    Write-Host ('L2TP phonebook security gate: ' + $acl + ' (unsafe ACL blocks future production use)')
    if ((Get-ItemProperty -LiteralPath $key -Name SystemPhonebook).SystemPhonebook -ne 'ok') { throw 'SYSTEM phonebook test did not complete' }
    if (Get-VpnConnection -Name $profile -AllUserConnection -ErrorAction SilentlyContinue) { throw 'L2TP profile not cleaned up' }
    Stop-Service $name
    (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    Write-Host 'LocalSystem common and private L2TP profile, routes, PSK and cancelled dial: OK (no handshake tested)'
} finally {
    $svc = Get-Service $name -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') { Stop-Service $name -Force -ErrorAction SilentlyContinue }
        & sc.exe delete $name | Out-Null
    }
    $entry = Get-VpnConnection -Name $profile -AllUserConnection -ErrorAction SilentlyContinue
    if ($entry) { Remove-VpnConnection -Name $profile -AllUserConnection -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
}
