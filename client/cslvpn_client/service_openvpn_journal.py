"""Separate durable journal namespace for the experimental OpenVPN driver.

This is not wired to an installed service. A nonempty journal deliberately
blocks recovery; there is currently no safe automated reset operation.
"""
from .service_tunnel_journal import WindowsTunnelJournalBackend

OPENVPN_JOURNAL_PATH = r'SOFTWARE\CSL\VPN-Service\OpenVpnOwnership'


class WindowsOpenVpnJournalBackend(WindowsTunnelJournalBackend):
    def __init__(self):
        super().__init__(path=OPENVPN_JOURNAL_PATH)
