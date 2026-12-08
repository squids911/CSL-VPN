# GitHub-hosted disposable Windows VM only. No real VPN or production changes.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Requires disposable GitHub CI' }
$taskName = 'CSL-RAS-CI-' + [Guid]::NewGuid().ToString('N')
$log = Join-Path $env:RUNNER_TEMP ($taskName + '.log')
$py = (Get-Command python.exe -ErrorAction Stop).Source
$script = (Resolve-Path './scripts/diagnose-ras-callback.py').Path
# Quote any literal apostrophe in paths; this command contains fake data only.
$pyQuoted = $py.Replace("'", "''")
$scriptQuoted = $script.Replace("'", "''")
$scenario = $env:CSL_RAS_DIAG_MODE
if ($scenario -notin @('delayed', 'immediate', 'callback', 'observe')) { throw 'Invalid CI diagnostic scenario' }
$argument = if ($scenario -eq 'immediate') { '--immediate' } elseif ($scenario -eq 'callback') { '--callback-cancel' } elseif ($scenario -eq 'observe') { '--observe' } else { '' }
$logQuoted = $log.Replace("'", "''")
$command = @"
`$ErrorActionPreference = 'Stop'
`$env:GITHUB_ACTIONS = 'true'
`$env:CSL_RAS_DISPOSABLE_CI = '1'
& '$pyQuoted' -u '$scriptQuoted' --system $argument *> '$logQuoted'
exit `$LASTEXITCODE
"@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$action = New-ScheduledTaskAction -Execute $exe -Argument ('-NoLogo -NoProfile -NonInteractive -EncodedCommand ' + $encoded)
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
try {
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal | Out-Null
    Start-ScheduledTask -TaskName $taskName
    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    $started = $false
    do {
        $task = Get-ScheduledTask -TaskName $taskName
        $details = Get-ScheduledTaskInfo -TaskName $taskName
        if ($task.State -eq 'Running' -or $details.LastRunTime.Year -gt 2000) { $started = $true }
        if ($started -and $task.State -ne 'Running' -and $details.LastTaskResult -ne 267011) { break }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log | Write-Host }
    if (-not $started -or $task.State -eq 'Running' -or $details.LastTaskResult -eq 267011) {
        throw 'SYSTEM RAS diagnostic timed out; VM will be discarded'
    }
    if ($details.LastTaskResult -ne 0) { throw ('SYSTEM RAS diagnostic failed: ' + $details.LastTaskResult) }
} finally {
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    # Do not terminate a potentially unresolved RAS owner or delete its task
    # while running. The runner disposes the entire VM after this CI job.
    if ($task -and $task.State -ne 'Running') {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
}
