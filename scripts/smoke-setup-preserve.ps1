# CI-only installer round trip. Guard against touching a real installation.
$ErrorActionPreference = "Stop"
$name = 'CslVpnClient'
$base = 'HKLM:\SOFTWARE\CSL\VPN'
$profileKey = Join-Path $base 'ServiceProfile'
$programData = Join-Path $env:ProgramData 'CSL-VPN'
$profileFile = Join-Path $programData 'client.json'
$uninstallKey = '{8F3C1D11-2A77-4D2E-9E7C-5B9C2A4E77C1}_is1'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Refusing to touch an existing service' }
if (Test-Path -LiteralPath $base) { throw 'Refusing to touch an existing registry key' }
if (Test-Path -LiteralPath $programData) { throw 'Refusing to touch existing client data' }
foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
    if (Test-Path -LiteralPath (Join-Path $root $uninstallKey)) { throw 'Refusing to touch an existing installation' }
}
$setup = @(Get-ChildItem -Path 'packaging/windows/dist/CSL-VPN-Setup-*.exe')
if ($setup.Count -ne 1) { throw 'Expected one Setup executable' }
$installDir = Join-Path ([IO.Path]::GetTempPath()) ('cslvpn-setup-ci-' + [guid]::NewGuid().ToString())
$log = Join-Path ([IO.Path]::GetTempPath()) ('cslvpn-setup-ci-' + [guid]::NewGuid().ToString() + '.log')
$canary = 'CI-ONLY-not-a-real-secret'
try {
    New-Item -Path $profileKey -Force | Out-Null
    New-ItemProperty -Path $profileKey -Name 'RetentionCanary' -Value $canary -PropertyType String | Out-Null
    New-Item -ItemType Directory -Path $programData | Out-Null
    Set-Content -LiteralPath $profileFile -Value '{"test":"CI-only"}' -Encoding utf8NoBOM
    $hash = (Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash
    $args = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-',
              '/TASKS=!wireguard,!softether,!autostart,!desktopicon', ('/DIR="' + $installDir + '"'), ('/LOG="' + $log + '"'))
    $p = Start-Process -FilePath $setup[0].FullName -ArgumentList $args -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Setup failed ($($p.ExitCode))" }
    if (-not (Test-Path -LiteralPath (Join-Path $installDir 'CSL-VPN.exe'))) { throw 'Client not installed' }
    $uninstaller = Join-Path $installDir 'unins000.exe'
    if (-not (Test-Path -LiteralPath $uninstaller)) { throw 'Uninstaller not found' }
    $p = Start-Process -FilePath $uninstaller -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Uninstall failed ($($p.ExitCode))" }
    if (-not (Test-Path -LiteralPath $profileFile) -or (Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash -ne $hash) { throw 'Uninstall removed or changed the client profile' }
    $retained = Get-ItemProperty -LiteralPath $profileKey -Name 'RetentionCanary'
    if ($retained.RetentionCanary -ne $canary) { throw 'Uninstall removed service profile registry data' }
    if (Test-Path -LiteralPath (Join-Path $installDir 'CSL-VPN.exe')) { throw 'Application was not removed' }
    Write-Host 'EXE Setup install/uninstall preserved profile and protected registry subtree: OK'
} finally {
    # These paths were all proven absent before the test; only CI fixtures removed.
    Remove-Item -LiteralPath $installDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $programData -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
}
