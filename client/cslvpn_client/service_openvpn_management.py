"""OpenVPN management protocol state machine, not connected to a socket.

Input must come only from a separately authenticated, process-identity-bound
OpenVPN management channel. A loopback port, or its password alone, does NOT
prove the server is the child we launched. The caller must frame bounded lines,
enforce timeouts, protect the management password file, never log input/output,
and close the channel when ownership is uncertain. No installed service uses
this experimental class.
"""
import re

from .service_tunnels import AuthorizationRejected, PermanentTunnelError

_SECRET = re.compile(r'[A-Za-z0-9_-]{32,128}\Z')
_STATES = frozenset(('CONNECTING', 'WAIT', 'AUTH', 'GET_CONFIG', 'ASSIGN_IP', 'ADD_ROUTES',
                     'CONNECTED', 'RECONNECTING', 'EXITING', 'RESOLVE', 'TCP_CONNECT'))


def _quote(value):
    if (type(value) is not str or not value or len(value) > 256
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        raise ValueError('invalid OpenVPN management credential')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


class OpenVpnManagement:
    """Consume already-framed lines and return commands to send on that channel.

    Must be used by one owner only, after OS-level peer verification. The
    state is a management report, not proof that VPN traffic is passing.
    Returned commands contain credentials and must never be logged.
    """
    def __init__(self, management_password, username, password):
        if type(management_password) is not str or not _SECRET.fullmatch(management_password):
            raise ValueError('invalid management password')
        self._management_password = management_password
        self._username = _quote(username)
        self._password = _quote(password)
        self._phase = 'greeting'
        self._state = 'starting'

    @property
    def state(self):
        return self._state

    def close(self):
        # Releasing references is not physical zeroization of Python strings.
        self._management_password = self._username = self._password = None
        self._phase = 'failed'
        self._state = 'closed'

    def feed(self, line):
        try:
            return self._feed(line)
        except (PermanentTunnelError, AuthorizationRejected):
            # A caller must tear down the authenticated channel after any
            # protocol error. Poison this machine too, so catching an error
            # cannot accidentally resend cached credentials or report a stale
            # CONNECTED state. Python strings cannot be reliably zeroed.
            self._phase = 'failed'
            if self._state not in ('auth-failed', 'fatal'):
                self._state = 'failed'
            self._management_password = self._username = self._password = None
            raise

    def _feed(self, line):
        if (type(line) is not str or len(line) > 4096 or '\x00' in line
                or '\r' in line or '\n' in line):
            raise PermanentTunnelError('invalid OpenVPN management message')
        if self._phase == 'failed':
            raise PermanentTunnelError('OpenVPN management session closed')
        if self._phase == 'greeting':
            if line == 'ENTER PASSWORD:':
                self._phase = 'password-sent'
                return [self._management_password + '\n']
            if line.startswith('>INFO:'): return []
            raise PermanentTunnelError('unexpected OpenVPN management greeting')
        if self._phase == 'password-sent':
            if line == 'SUCCESS: password is correct':
                self._phase = 'ready'
                self._management_password = None
                return ['state on\n']
            if line.startswith('>INFO:'): return []
            raise PermanentTunnelError('OpenVPN management authentication failed')
        if line.startswith('>PASSWORD:Verification Failed:'):
            self._state = 'auth-failed'
            self._phase = 'failed'
            raise AuthorizationRejected('OpenVPN authentication rejected')
        if line.startswith('>PASSWORD:Need '):
            if line != ">PASSWORD:Need 'Auth' username/password":
                raise PermanentTunnelError('unsupported OpenVPN authentication request')
            return ['username "Auth" ' + self._username + '\n',
                    'password "Auth" ' + self._password + '\n']
        if line.startswith('>HOLD:'):
            # Releasing before the notification is delivered can be lost.
            # Disable subsequent holds so OpenVPN can reconnect automatically.
            if not line.startswith('>HOLD:Waiting for hold release'):
                raise PermanentTunnelError('unexpected OpenVPN hold state')
            return ['hold off\n', 'hold release\n']
        if line.startswith('>STATE:'):
            fields = line[len('>STATE:'):].split(',')
            if len(fields) < 3 or not fields[0].isdigit() or fields[1] not in _STATES:
                raise PermanentTunnelError('invalid OpenVPN management state')
            state = fields[1]
            if state == 'RECONNECTING' and fields[2] == 'auth-failure':
                self._state, self._phase = 'auth-failed', 'failed'
                raise AuthorizationRejected('OpenVPN authentication rejected')
            if state == 'CONNECTED' and fields[2] != 'SUCCESS':
                raise PermanentTunnelError('invalid OpenVPN connected state')
            self._state = state.lower()
            return []
        if line.startswith('>FATAL:'):
            self._state = 'fatal'
            raise PermanentTunnelError('OpenVPN terminated')
        # Success and informational responses may interleave with events.
        # Do not reflect any arbitrary text to the IPC client or logs.
        if line.startswith(('SUCCESS:', '>INFO:', '>BYTECOUNT:', '>LOG:', '>ECHO:')):
            return []
        if line.startswith('ERROR:'):
            raise PermanentTunnelError('OpenVPN management command failed')
        raise PermanentTunnelError('unexpected OpenVPN management message')
