# HOME preflight only. Read service state and startup type; never start services,
# create VPN profiles, change routes, inspect credentials, or dial.
# A stopped service may be demand-started by Windows; it is not a test failure.
$ErrorActionPreference = 'Stop'
$validStatus = @('Running', 'Stopped', 'StartPending', 'StopPending', 'Paused', 'PausePending', 'ContinuePending')
$validStart = @('Auto', 'Manual', 'Disabled', 'Boot', 'System')
foreach ($name in @('RasMan', 'PolicyAgent', 'IKEEXT')) {
    $status = 'unknown'
    $start = 'unknown'
    try {
        $service = Get-Service -Name $name -ErrorAction Stop
        if ([string]$service.Status -in $validStatus) { $status = [string]$service.Status }
        $startType = [string]$service.StartType
        if ($startType -in $validStart) { $start = $startType }
    } catch { }
    Write-Host "::notice::HOME RAS prerequisite: service=$name; status=$status; start=$start"
}
# L2TP needs the WAN Miniport (L2TP) device; a missing or failed adapter blocks
# every L2TP attempt before any credentials are used. Only presence and the
# fixed device status are reported.
$miniport = 'unknown'
try {
    $devices = @(Get-PnpDevice -Class Net -ErrorAction Stop | Where-Object { $_.FriendlyName -match 'WAN Miniport \(L2TP\)' })
    if ($devices.Count -eq 0) { $miniport = 'absent' }
    elseif (@($devices | Where-Object { [string]$_.Status -eq 'OK' }).Count -gt 0) { $miniport = 'present-ok' }
    else { $miniport = 'present-error' }
} catch { }
Write-Host "::notice::HOME L2TP WAN Miniport: state=$miniport"
Write-Host 'Read-only observation, not proof that L2TP or the server will connect.'
