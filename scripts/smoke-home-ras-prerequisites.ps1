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
        if ([string]$service.StartType -in $validStart) { $start = [string]$service.StartType }
    } catch { }
    Write-Host "::notice::HOME RAS prerequisite: service=$name; status=$status; start=$start"
}
Write-Host 'Read-only observation, not proof that L2TP or the server will connect.'
