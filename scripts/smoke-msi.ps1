# Smoke test the MSI in an isolated CI runner. It must install and uninstall
# without starting any external dependency installers or deleting client data.
$ErrorActionPreference = "Stop"
$msi = Get-ChildItem "packaging/windows/dist/*.msi" | Select-Object -First 1
if (-not $msi) { throw "MSI not found" }
$data = Join-Path $env:ProgramData "CSL-VPN"
New-Item -ItemType Directory -Force $data | Out-Null
$sentinel = Join-Path $data "ci-preserve-test.txt"
Set-Content -LiteralPath $sentinel -Value "preserve"
function Invoke-Msi([string]$mode, [string]$logName) {
    $log = Join-Path $env:RUNNER_TEMP $logName
    $p = Start-Process -FilePath "msiexec.exe" -ArgumentList @($mode, ('"' + $msi.FullName + '"'), '/qn', '/norestart', '/l*v', ('"' + $log + '"')) -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        Get-Content -LiteralPath $log -Tail 100 | ForEach-Object { Write-Host "::error::$_" }
        throw "MSI $mode failed with exit code $($p.ExitCode)"
    }
}
try {
    Invoke-Msi "/i" "cslvpn-msi-install.log"
    $paths = @((Join-Path $env:ProgramFiles 'CSL-VPN\CSL-VPN.exe'), (Join-Path ${env:ProgramFiles(x86)} 'CSL-VPN\CSL-VPN.exe'))
    if (-not ($paths | Where-Object { Test-Path -LiteralPath $_ })) { throw "Installed application missing" }
    if (Get-Service -Name CslVpnClient -ErrorAction SilentlyContinue) { throw "Unexpected fake service" }
    Invoke-Msi "/x" "cslvpn-msi-uninstall.log"
    if (-not (Test-Path -LiteralPath $sentinel)) { throw "Uninstall deleted client data" }
    if ($paths | Where-Object { Test-Path -LiteralPath $_ }) { throw "Application remains after uninstall" }
    Write-Host "MSI install and uninstall: OK"
} finally {
    Remove-Item -LiteralPath $sentinel -Force -ErrorAction SilentlyContinue
}
