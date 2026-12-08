"""Strict parsing for native SoftEther client profiles, no OS operations.

The external client's management API and shared account store require further
ownership, credential isolation and certificate-pinning work before integration.
"""
from dataclasses import dataclass, field
import re
from .service_certificate import certificate_der
from .service_l2tp_config import validated_routes
from .service_wireguard import _endpoint


@dataclass(frozen=True)
class SoftEtherConfig:
    endpoint: str
    hub: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    routes: tuple[str, ...]
    server_certificate: str = field(repr=False)


def parse_softether_config(profile):
    if not profile.enrolled or profile.protocol != 'softether-udp' or profile.office_mode:
        raise ValueError('invalid SoftEther profile')
    try: text = profile.configs['softether-udp']['config']
    except (KeyError, TypeError): raise ValueError('missing SoftEther profile') from None
    if type(text) is not str or not text or len(text) > 65536 or '\x00' in text:
        raise ValueError('invalid SoftEther profile')
    values = {}
    cert_lines = []
    keys = {'accountname', 'hostname', 'port', 'hub', 'username', 'password', 'encrypt', 'cipher'}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith('# CSL-Server-Cert: '):
            cert_lines.append(line[len('# CSL-Server-Cert: '):])
            continue
        if not line or line.startswith(('#', ';')): continue
        if '=' not in line: raise ValueError('invalid SoftEther directive')
        key, value = (part.strip() for part in line.split('=', 1))
        key = key.lower()
        if (key not in keys or key in values or not value or len(value) > 256
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
            raise ValueError('invalid SoftEther directive')
        values[key] = value
    if set(values) != keys or values['encrypt'] != '1' or values['cipher'] != 'AES128-SHA':
        raise ValueError('invalid SoftEther security')
    # Only identifiers accepted by the current server templates. None of the
    # supplied account names is used as a system resource identifier.
    for key in ('username', 'hub'):
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', values[key]):
            raise ValueError('invalid SoftEther identity')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,256}', values['password']):
        raise ValueError('invalid SoftEther credential')
    endpoint = values['hostname'] + ':' + values['port']
    if ':' in values['hostname'] or _endpoint(endpoint) != endpoint:
        raise ValueError('invalid SoftEther endpoint')
    cert = '\n'.join(cert_lines) + '\n'
    # A missing/invalid certificate cannot fall back to anonymous verification.
    # VPN Client must separately parse it and pin the exact server certificate.
    certificate_der(cert)
    return SoftEtherConfig(endpoint, values['hub'], values['username'], values['password'],
                           validated_routes(profile), cert)
