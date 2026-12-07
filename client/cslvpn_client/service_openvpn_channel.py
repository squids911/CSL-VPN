"""Experimental management transport, NOT wired to the Windows service.

The caller supplies an already-connected socket, an OpenVPN state machine,
exclusive ownership and a *real* peer verifier. Before receiving and before
sending each command the verifier must authenticate the remote TCP tuple to a
still-live retained trusted process handle, and raise on uncertainty. Socket
peer ownership, binary integrity, protected management secret delivery, and
complete process/network cleanup are NOT provided here. A password alone does
not authenticate the peer. Never log frames, commands or exception causes.

One owner thread only; do not call these methods concurrently. A CONNECTED
state is merely the latest management report, not proof of VPN traffic. A
caller must keep pumping notifications and invalidate state on any failure.
"""
import socket
import time

from .service_openvpn_framing import OpenVpnManagementFramer
from .service_openvpn_management import OpenVpnManagement
from .service_tunnels import AuthorizationRejected, PermanentTunnelError, TemporaryTunnelError


class OpenVpnManagementChannel:
    def __init__(self, channel, machine, verify_peer):
        if not isinstance(machine, OpenVpnManagement) or not callable(verify_peer):
            raise ValueError('invalid OpenVPN management channel')
        self._channel = channel
        self._machine = machine
        self._verify_peer = verify_peer
        self._framer = OpenVpnManagementFramer()
        self._closed = False
        self._auth_prompt_count = 0

    @property
    def state(self):
        return self._machine.state

    @property
    def auth_prompt_count(self):
        return self._auth_prompt_count

    def close(self):
        if not self._closed:
            self._closed = True
            self._machine.close()
            try: self._channel.close()
            except OSError: pass

    def _verify(self):
        try:
            # The Windows verifier returns None after a successful check;
            # returning False or True is not accepted as verification.
            result = self._verify_peer(self._channel)
            if result is not None: raise ValueError('invalid verification result')
        except Exception:
            raise PermanentTunnelError('OpenVPN management peer verification failed') from None

    def pump(self, cancel, timeout=1.0):
        """Consume one received chunk. False means an idle poll timed out.

        Caller must enforce an overall connect/shutdown deadline. A timeout
        while *sending*, cancellation, EOF, an unverified peer or a malformed
        message closes the session and cannot be retried with cached secrets.
        The verifier and OS calls themselves must also be bounded by caller
        policy. The socket timeout is changed and not restored.
        """
        if self._closed: raise PermanentTunnelError('OpenVPN management channel closed')
        if type(timeout) not in (int, float) or not 0 < timeout <= 30:
            raise ValueError('invalid management timeout')
        deadline = time.monotonic() + timeout
        try:
            while True:
                if cancel.is_set(): raise TemporaryTunnelError('OpenVPN connection cancelled')
                self._verify()
                remaining = deadline - time.monotonic()
                if remaining <= 0: return False
                self._channel.settimeout(min(remaining, .2))
                try:
                    chunk = self._channel.recv(4096)
                except socket.timeout:
                    continue
                if not chunk: raise TemporaryTunnelError('OpenVPN management channel closed')
                if cancel.is_set(): raise TemporaryTunnelError('OpenVPN connection cancelled')
                for line in self._framer.feed(chunk):
                    if line == ">PASSWORD:Need 'Auth' username/password":
                        self._auth_prompt_count += 1
                    for command in self._machine.feed(line):
                        if cancel.is_set(): raise TemporaryTunnelError('OpenVPN connection cancelled')
                        # Authentication must precede *every* secret or control
                        # message, including the initial management password.
                        self._verify()
                        if cancel.is_set(): raise TemporaryTunnelError('OpenVPN connection cancelled')
                        remaining = deadline - time.monotonic()
                        if remaining <= 0: raise TemporaryTunnelError('OpenVPN management send timed out')
                        self._channel.settimeout(min(remaining, .2))
                        try:
                            self._channel.sendall(command.encode('utf-8'))
                        except (OSError, UnicodeError):
                            raise TemporaryTunnelError('OpenVPN management send failed') from None
                return True
        except (PermanentTunnelError, AuthorizationRejected, TemporaryTunnelError):
            self.close()
            raise
        except OSError:
            self.close()
            raise TemporaryTunnelError('OpenVPN management I/O failed') from None
