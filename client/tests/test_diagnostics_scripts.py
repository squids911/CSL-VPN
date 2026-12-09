"""Static checks for the user-facing diagnostics script.

No PowerShell is executed: these tests only assert that the script stays
read-only, never prints secrets and keeps the rows that support needs.
WireGuard-only: строки и проверки L2TP/SoftEther/IPsec удалены из продукта.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIAG = (ROOT / 'scripts' / 'Get-CslVpnDiagnostics.ps1').read_text(encoding='utf-8-sig')


def test_diagnostics_has_settings_and_profile_rows():
    for row in ('WireGuard', 'Служба CslVpnClient', 'Туннель WireGuard',
                'Файлы клиента', 'Сервер /health', 'Сети на сервере', 'Профиль клиента'):
        assert row in DIAG, row


def test_diagnostics_has_no_removed_protocol_rows():
    for gone in ('SoftEther', 'L2TP', 'IPsec', 'PolicyAgent', 'RAS', 'IKEEXT'):
        assert gone not in DIAG, gone


def test_diagnostics_never_prints_secret_fields():
    for forbidden in ('L2tpPsk', 'GetNetworkCredential().Password', 'agent_token',
                      'private_key', 'master_password', 'PrivateKey'):
        assert forbidden not in DIAG, forbidden


def test_diagnostics_accepts_host_without_scheme_and_rejects_junk():
    assert 'TryCreate' in DIAG and "https://' + $candidate" in DIAG
    assert 'адрес сервера не задан или некорректен' in DIAG


def test_diagnostics_does_not_change_vpn_state():
    for forbidden in ('Add-VpnConnection', 'Remove-VpnConnection', 'Set-VpnConnection',
                      'Set-ItemProperty', 'New-ItemProperty', 'Restart-Service', 'Stop-Service',
                      'rasdial', 'wevtutil sl'):
        assert forbidden not in DIAG, forbidden
