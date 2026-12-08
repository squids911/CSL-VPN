# CI-only installer round trip. Guard against touching a real installation.
$ErrorActionPreference = "Stop"
$name = 'CslVpnClient'
$base = 'HKLM:\SOFTWARE\CSL\VPN'
$oldSubkey = Join-Path $base 'OldRootCanary'
$serviceBase = 'HKLM:\SOFTWARE\CSL\VPN-Service'
$profileKey = Join-Path $serviceBase 'Profile'
$programData = Join-Path $env:ProgramData 'CSL-VPN'
$profileFile = Join-Path $programData 'client.json'
$uninstallKey = '{8F3C1D11-2A77-4D2E-9E7C-5B9C2A4E77C1}_is1'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Refusing to touch an existing service' }
if (Test-Path -LiteralPath $base) { throw 'Refusing to touch an existing registry key' }
if (Test-Path -LiteralPath $serviceBase) { throw 'Refusing to touch existing service data' }
if (Test-Path -LiteralPath $programData) { throw 'Refusing to touch existing client data' }
foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
    if (Test-Path -LiteralPath (Join-Path $root $uninstallKey)) { throw 'Refusing to touch an existing installation' }
}
$setup = @(Get-ChildItem -Path 'packaging/windows/dist/CSL-VPN-Setup-*.exe')
if ($setup.Count -ne 1) { throw 'Expected one Setup executable' }
$installDir = Join-Path $env:ProgramFiles 'CSL-VPN'
$wgCiDir = Join-Path $env:SystemRoot 'System32\config\systemprofile\CSL-VPN-Tunnels'
if ((Test-Path -LiteralPath $installDir) -or (Test-Path -LiteralPath $wgCiDir)) { throw 'Refusing to overwrite existing installation data' }
$log = Join-Path ([IO.Path]::GetTempPath()) ('cslvpn-setup-ci-' + [guid]::NewGuid().ToString() + '.log')
$canary = 'CI-ONLY-not-a-real-secret'
$legacySource = 'packaging/windows/setup-previous-ci.iss'
$legacyExe = 'packaging/windows/dist/CSL-VPN-Setup-0.0.0.exe'
if ((Test-Path -LiteralPath $legacySource) -or (Test-Path -LiteralPath $legacyExe)) { throw 'Refusing to overwrite old installer fixture' }
try {
    New-Item -Path $oldSubkey -Force | Out-Null
    New-ItemProperty -Path $oldSubkey -Name 'RetentionCanary' -Value $canary -PropertyType String | Out-Null
    New-Item -Path $profileKey -Force | Out-Null
    New-ItemProperty -Path $profileKey -Name 'RetentionCanary' -Value $canary -PropertyType String | Out-Null
    New-Item -ItemType Directory -Path $programData | Out-Null
    # The SYSTEM service must not trust a profile writable by ordinary users.
    # This CI fixture is not a real profile and can be locked down explicitly.
    & icacls.exe $programData /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect CI profile directory' }
    & icacls.exe $programData /setowner '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not set CI profile owner' }
    Set-Content -LiteralPath $profileFile -Value '{"server":"https://example.test","networks":{}}' -Encoding utf8NoBOM
    & icacls.exe $profileFile /setowner '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not set CI profile file owner' }
    $hash = (Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash
    $args = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-',
              '/TASKS=!wireguard,!softether,!autostart,!desktopicon', ('/DIR="' + $installDir + '"'), ('/LOG="' + $log + '"'))
    # Deny an unsafe legacy profile rather than importing attacker-writable
    # configuration into a LocalSystem-owned service.
    & icacls.exe $profileFile /grant:r '*S-1-5-32-545:M' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not make insecure fixture' }
    # The new helper returns a fixed, non-sensitive code without weakening the guard.
    $helper = (Resolve-Path 'packaging/windows/CSL-VPN-Service.exe').Path
    $probe = Start-Process -FilePath $helper -ArgumentList '--setup-prepare' -Wait -PassThru
    if ($probe.ExitCode -ne 20) { throw "Unsafe profile guard classification failed ($($probe.ExitCode))" }
    $p = Start-Process -FilePath $setup[0].FullName -ArgumentList $args -Wait -PassThru
    if ($p.ExitCode -eq 0 -or (Get-Service -Name $name -ErrorAction SilentlyContinue)) { throw 'Unsafe profile was accepted' }
    # Explicit opt-in: install in clean-profile mode without importing the
    # untrusted profile. Keep the original data and leave the default blocked.
    & icacls.exe $programData /grant:r '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create unsafe CI directory fixture' }
    $cleanArgs = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-',
                   '/TASKS=cleanprofile,!wireguard,!softether,!autostart,!desktopicon',
                   ('/DIR="' + $installDir + '"'), ('/LOG="' + $log + '"'))
    $p = Start-Process -FilePath $setup[0].FullName -ArgumentList $cleanArgs -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 60 | Out-Host }
        throw "Explicit clean-profile Setup failed ($($p.ExitCode))"
    }
    $cleanService = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if (-not $cleanService -or $cleanService.State -ne 'Running' -or
        $cleanService.PathName -notmatch '--experimental-multiprotocol-clean-profile') { throw 'Clean-profile service mode not running' }
    $protected = Get-ItemProperty -LiteralPath $profileKey -Name 'ProfileV1'
    $state = [Text.Encoding]::UTF8.GetString($protected.ProfileV1) | ConvertFrom-Json
    if ($state.state.server -eq 'https://example.test' -or @($state.state.networks.PSObject.Properties).Count -ne 0) {
        throw 'Clean-profile mode unexpectedly imported legacy state'
    }
    if ((Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash -ne $hash) { throw 'Clean-profile mode changed legacy data' }
    $p = Start-Process -FilePath (Join-Path $installDir 'unins000.exe') -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($p.ExitCode -ne 0 -or (Get-Service -Name $name -ErrorAction SilentlyContinue)) { throw 'Clean-profile test uninstall failed' }
    if ((Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash -ne $hash) { throw 'Clean-profile uninstall changed legacy data' }
    # Remove only the protected test value created by this disposable CI test.
    Remove-ItemProperty -LiteralPath $profileKey -Name 'ProfileV1'
    & icacls.exe $programData /remove:g '*S-1-5-32-545' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore CI directory protection' }
    & icacls.exe $profileFile /remove:g '*S-1-5-32-545' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore CI profile protection' }
    Write-Host 'Explicit clean-profile install preserved unsafe legacy profile and did not import it: OK'
    if ((Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash -ne $hash) { throw 'Unsafe profile test changed data' }
    # A foreign SCM registration with the same name must never be touched.
    New-Service -Name $name -BinaryPathName ('"' + (Join-Path $env:SystemRoot 'System32\svchost.exe') + '" -k netsvcs') -StartupType Manual | Out-Null
    $before = (Get-CimInstance Win32_Service -Filter "Name='$name'").PathName
    $p = Start-Process -FilePath $setup[0].FullName -ArgumentList $args -Wait -PassThru
    $after = (Get-CimInstance Win32_Service -Filter "Name='$name'").PathName
    if ($p.ExitCode -eq 0 -or $before -ne $after) { throw 'Foreign service was modified' }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not remove foreign service fixture' }
    for ($i = 0; $i -lt 100 -and (Get-Service -Name $name -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 100 }
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Foreign service fixture still deleting' }
    Write-Host 'Unsafe legacy profile and foreign SCM service rejected without modification: OK'
    $p = Start-Process -FilePath $setup[0].FullName -ArgumentList $args -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 80 | Out-Host }
        $env:PYTHONPATH = 'client'
        python -c "from cslvpn_client.service_setup import ServiceSetup; from cslvpn_client.service_setup_windows import WindowsServiceSetup; ServiceSetup(WindowsServiceSetup()).prepare()"
        Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
        throw "Setup failed ($($p.ExitCode))"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $installDir 'CSL-VPN.exe'))) { throw 'Client not installed' }
    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if (-not $svc -or $svc.State -ne 'Running' -or $svc.StartMode -ne 'Auto' -or $svc.StartName -notin @('LocalSystem', '.\LocalSystem')) { throw 'Setup did not install an automatic LocalSystem service' }
    if ($svc.PathName -notmatch '--experimental-multiprotocol') { throw 'Setup did not configure the multiprotocol runtime' }
    # A previous experimental RAS process may have crashed after RasDial.
    # The multiprotocol service must not silently bypass that ownership intent,
    # and the elevated Setup helper must not delete a still-owned service.
    Stop-Service -Name $name
    (Get-Service -Name $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
    $rasKey = Join-Path $serviceBase 'RasOwnership'
    if (-not (Test-Path -LiteralPath $rasKey)) { throw 'RAS safety gate did not initialize its journal' }
    $fakeJournal = '{"version":1,"entries":{"ci":{"name":"cslv-11111111111111111111","phase":"dialing","guid":"a57c3e29-c48a-4cdc-b371-86749d2f1b10"}}}'
    New-ItemProperty -LiteralPath $rasKey -Name 'RasOwnershipV1' -PropertyType Binary -Value ([Text.Encoding]::ASCII.GetBytes($fakeJournal)) -Force | Out-Null
    $unexpectedStart = $false
    try { Start-Service -Name $name -ErrorAction Stop; $unexpectedStart = $true } catch { }
    if ($unexpectedStart) { throw 'Multiprotocol service ignored unresolved RAS ownership' }
    $helper = Join-Path $installDir 'CSL-VPN-Service.exe'
    $p = Start-Process -FilePath $helper -ArgumentList '--setup-uninstall' -Wait -PassThru
    if ($p.ExitCode -eq 0 -or -not (Get-Service -Name $name -ErrorAction SilentlyContinue)) { throw 'Unresolved RAS ownership did not block uninstall' }
    Remove-ItemProperty -LiteralPath $rasKey -Name 'RasOwnershipV1'
    Start-Service -Name $name
    (Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    Write-Host 'Service startup and Setup cleanup reject unresolved RAS ownership: OK'
    $uninstaller = Join-Path $installDir 'unins000.exe'
    if (-not (Test-Path -LiteralPath $uninstaller)) { throw 'Uninstaller not found' }
    $p = Start-Process -FilePath $uninstaller -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Uninstall failed ($($p.ExitCode))" }
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Uninstall left service registered' }
    if (-not (Test-Path -LiteralPath $profileFile) -or (Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash -ne $hash) { throw 'Uninstall removed or changed the client profile' }
    $retained = Get-ItemProperty -LiteralPath $profileKey -Name 'RetentionCanary'
    if ($retained.RetentionCanary -ne $canary) { throw 'Uninstall removed service profile registry data' }
    if (Test-Path -LiteralPath (Join-Path $installDir 'CSL-VPN.exe')) { throw 'Application was not removed' }
    $oldRetained = Get-ItemProperty -LiteralPath $oldSubkey -Name 'RetentionCanary'
    if ($oldRetained.RetentionCanary -ne $canary) { throw 'Fresh uninstall removed legacy registry subtree' }
    Write-Host 'EXE Setup install/uninstall preserved profile and protected registry subtree: OK'

    # Simulate the old installer's destructive registry flag. Inno may retain
    # old uninstall log entries across upgrades, so service secrets must live
    # outside the old SOFTWARE\CSL\VPN tree.
    Remove-Item -LiteralPath $base -Recurse -Force
    $source = Get-Content -LiteralPath 'packaging/windows/setup.iss' -Raw -Encoding utf8
    $oldLine = 'ValueName: "ServerUrl"; ValueData: "{#MyAppURL}"; Flags: uninsdeletevalue'
    $newLine = 'ValueName: "ServerUrl"; ValueData: "{#MyAppURL}"; Flags: uninsdeletekey'
    if (-not $source.Contains($oldLine)) { throw 'Could not prepare previous installer fixture' }
    Set-Content -LiteralPath $legacySource -Value $source.Replace($oldLine, $newLine) -Encoding utf8NoBOM
    $candidates = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "${env:ProgramFiles}\Inno Setup 6\ISCC.exe", "${env:CommonProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "${env:CommonProgramFiles}\Inno Setup 6\ISCC.exe", (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'))
    $iscc = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if (-not $iscc) { $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue; if ($cmd) { $iscc = $cmd.Source } }
    if (-not $iscc) { throw 'ISCC is required for upgrade test' }
    & $iscc '/DMyAppVersion=0.0.0' $legacySource | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $legacyExe)) { throw 'Previous installer fixture failed to build' }
    $p = Start-Process -FilePath (Resolve-Path $legacyExe).Path -ArgumentList $args -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Previous Setup failed ($($p.ExitCode))" }
    # Previous released-in-branch service mode was WireGuard-only. Simulate
    # that exact owned command and confirm Setup upgrades it without changing
    # its executable identity or the retained profile.
    Stop-Service -Name $name
    (Get-Service -Name $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
    & sc.exe config $name binPath= ('"' + (Join-Path $installDir 'CSL-VPN-Service.exe') + '" --experimental-wireguard') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not set old service mode fixture' }
    $p = Start-Process -FilePath $setup[0].FullName -ArgumentList $args -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Upgrade Setup failed ($($p.ExitCode))" }
    $upgraded = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($upgraded.PathName -notmatch '--experimental-multiprotocol' -or $upgraded.State -ne 'Running') { throw 'Upgrade did not enable multiprotocol service' }
    $p = Start-Process -FilePath $uninstaller -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Upgrade uninstall failed ($($p.ExitCode))" }
    if (-not (Test-Path -LiteralPath $profileFile) -or (Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash -ne $hash) { throw 'Upgrade/uninstall changed the client profile' }
    $retained = Get-ItemProperty -LiteralPath $profileKey -Name 'RetentionCanary'
    if ($retained.RetentionCanary -ne $canary) { throw 'Upgrade/uninstall removed service registry data' }
    Write-Host 'Upgrade from simulated old installer and uninstall preserved both profile stores: OK'
} finally {
    # These paths were all proven absent before the test; only CI fixtures removed.
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') { Stop-Service $name -Force -ErrorAction SilentlyContinue }
        & sc.exe delete $name | Out-Null
    }
    Remove-Item -LiteralPath $wgCiDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $installDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $programData -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $serviceBase -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $legacySource -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $legacyExe -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
}
