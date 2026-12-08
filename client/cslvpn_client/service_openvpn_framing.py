"""Bounded streaming framing for the experimental OpenVPN management client.

Not a socket, peer verifier, authentication mechanism, or timeout: the caller
must independently verify the peer *before* sending any secret, hold ownership
throughout the connection, and enforce deadlines/cancellation. This module is
not connected to the installed service. Never log frames or pending bytes.
"""
from .service_tunnels import PermanentTunnelError

_PROMPT = b'ENTER PASSWORD:'  # OpenVPN sends this prompt without a newline.
_MAX_LINE = 4096
_MAX_BUFFER = 4 * _MAX_LINE


class OpenVpnManagementFramer:
    """Decode newline messages and the initial non-newline password prompt.

    Each call is bounded: at most 16 KiB of new or pending bytes. Input uses
    strict UTF-8 and CRLF or LF, and there can be at most one password prompt.
    A protocol error poisons this instance: discard the channel and machine.
    """
    def __init__(self):
        self._pending = bytearray()
        self._prompt_seen = False
        self._failed = False

    def _fail(self):
        self._pending.clear()
        self._failed = True
        raise PermanentTunnelError('invalid OpenVPN management framing') from None

    def feed(self, chunk):
        if self._failed:
            raise PermanentTunnelError('OpenVPN management framing closed')
        if type(chunk) is not bytes or len(chunk) > _MAX_BUFFER or len(self._pending) + len(chunk) > _MAX_BUFFER:
            self._fail()
        self._pending.extend(chunk)
        lines = []
        while self._pending:
            if not self._prompt_seen and self._pending.startswith(_PROMPT):
                del self._pending[:len(_PROMPT)]
                self._prompt_seen = True
                lines.append('ENTER PASSWORD:')
                continue
            try:
                end = self._pending.index(10)
            except ValueError:
                break
            raw = bytes(self._pending[:end])
            del self._pending[:end + 1]
            if raw.endswith(b'\r'):
                raw = raw[:-1]
            try:
                line = raw.decode('utf-8', errors='strict')
            except UnicodeError:
                self._fail()
            if len(line) > _MAX_LINE or '\x00' in line or '\r' in line:
                self._fail()
            lines.append(line)
        return lines

    def finish(self):
        """On EOF, reject a truncated message; callers still close the session."""
        if self._failed or self._pending:
            self._fail()
