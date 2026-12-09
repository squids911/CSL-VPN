"""Static checks for the user-facing Host diagnostics scripts.

No PowerShell is executed: these tests only assert that the scripts stay
read-only, never print secrets and keep the settings rows that a previous
release had to omit.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

DIAG = (ROOT / 'scripts' / 'Get-CslVpnDiagnostics.ps1').read_text(encoding='utf-8-sig')
TARGET = (ROOT / 'scripts' / 'Get-CslVpnL2tpTarget.ps1').read_text(encoding='utf-8-sig')


def test_diagnostics_has_settings_and_profile_rows():
    for row in ('WireGuard', 'SoftEther', 'IPsec (PolicyAgent)', 'Служба CslVpnClient',
                'Туннель WireGuard', 'Файлы клиента', 'Сервер /health', 'Сети на сервере',
                'L2TP WAN Miniport', 'L2TP NAT-T', 'L2TP попытки и коды', 'Профиль клиента'):
        assert row in DIAG, row


def test_diagnostics_never_prints_secret_fields():
    for forbidden in ('L2tpPsk', 'GetNetworkCredential().Password', 'agent_token',
                      'private_key', 'master_password'):
        assert forbidden not in DIAG, forbidden


def test_diagnostics_accepts_host_without_scheme_and_rejects_junk():
    assert 'TryCreate' in DIAG and "https://' + $candidate" in DIAG
    assert 'адрес сервера не задан или некорректен' in DIAG


def test_target_script_is_read_only_by_default():
    # The live attempt must be gated behind the explicit ipsec action.
    assert "ValidateSet('target', 'ipsec')" in TARGET
    assert "if ($Action -ne 'ipsec')" in TARGET
    ipsec_part = TARGET.split("if ($Action -ne 'ipsec')", 1)[1]
    assert 'rasdial' in ipsec_part
    assert 'wevtutil sl Microsoft-Windows-IKEEXT/Operational /e:true' in ipsec_part
    assert 'wevtutil sl Microsoft-Windows-IKEEXT/Operational /e:false' in ipsec_part


def test_target_script_does_not_change_vpn_state():
    for forbidden in ('Add-VpnConnection', 'Remove-VpnConnection', 'Set-VpnConnection',
                      'Set-ItemProperty', 'New-ItemProperty', 'Restart-Service', 'Stop-Service'):
        assert forbidden not in TARGET, forbidden


def test_target_script_prints_no_secret_values():
    for forbidden in ('GetNetworkCredential().Password)', '$cred.Password'):
        assert forbidden not in TARGET, forbidden
    # The PSK is only reported as a presence flag, never as a value.
    assert 'pskFlag' in TARGET
    assert "Write-Line (\"L2TP PSK              : {0}\" -f $pskFlag)" in TARGET.replace('\r\n', '\n')
