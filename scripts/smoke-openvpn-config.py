#!/usr/bin/env python3
"""Local OpenVPN 2.6+ config smoke, no TUN, Windows service or SoftEther.

Set CSL_OPENVPN_BIN to the executable if it isn't on PATH. Uses temporary test
certificates and loopback UDP. Confirms TLS leaf pin and data cipher acceptance;
this is NOT a VPN traffic, credential, installation or reboot test.
"""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_certificate import certificate_fingerprint
from cslvpn_client.service_openvpn_config import OpenVpnConfig, render_openvpn_config
from cslvpn_client.service_openvpn_management import OpenVpnManagement

binary = os.environ.get('CSL_OPENVPN_BIN') or shutil.which('openvpn')
openssl = shutil.which('openssl')
if not binary or not openssl:
    raise SystemExit('OpenVPN 2.6+ and OpenSSL are required')


def run(args, directory):
    subprocess.run(args, cwd=directory, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)


def observed(path, expected, proc, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        text = path.read_text(errors='replace') if path.exists() else ''
        if expected in text: return
        if proc.poll() is not None: raise RuntimeError('OpenVPN exited before expected state')
        time.sleep(.1)
    raise RuntimeError('OpenVPN test timed out before expected state')


def terminate(proc):
    if proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait(timeout=5)


with tempfile.TemporaryDirectory(prefix='csl-openvpn-test-') as temporary:
    path = Path(temporary)
    run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-keyout', 'ca.key',
         '-out', 'ca.crt', '-subj', '/CN=CSL-Test-CA', '-addext', 'basicConstraints=critical,CA:TRUE'], path)
    for name in ('server', 'client'):
        run([openssl, 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key', '-out', name + '.csr',
             '-subj', '/CN=' + name], path)
        usage = 'serverAuth' if name == 'server' else 'clientAuth'
        (path / (name + '.ext')).write_text('basicConstraints=critical,CA:FALSE\n'
            'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=' + usage + '\n')
        run([openssl, 'x509', '-req', '-days', '1', '-in', name + '.csr', '-CA', 'ca.crt',
             '-CAkey', 'ca.key', '-CAcreateserial', '-out', name + '.crt', '-extfile', name + '.ext'], path)
    # Probe an ephemeral loopback port, then start the server. This is a CI
    # test only: another local process could race the port bind.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(('127.0.0.1', 0)); port = probe.getsockname()[1]
    (path / 'server.ovpn').write_text(f'''tls-server
dev null
proto udp
local 127.0.0.1
port {port}
ca ca.crt
cert server.crt
key server.key
dh none
data-ciphers AES-128-CBC
auth SHA1
verb 3
''')
    leaf = (path / 'server.crt').read_text()
    cfg = OpenVpnConfig(f'127.0.0.1:{port}', 'test@hub', 'dummy-password', leaf, ('198.18.0.0/24',))
    # Local null-device TLS test only: avoid real interfaces and routes; add a
    # test client certificate because this is OpenVPN P2P, not SoftEther.
    client = render_openvpn_config(cfg).replace('dev tun\n', 'dev null\n').replace(
        'route 198.18.0.0 255.255.255.0 vpn_gateway\n', '')
    client += 'cert client.crt\nkey client.key\nverb 3\n'
    (path / 'client.ovpn').write_text(client)
    mismatch = client.replace(certificate_fingerprint(leaf), certificate_fingerprint((path / 'ca.crt').read_text()))
    if mismatch == client: raise RuntimeError('fingerprint was not replaced')
    (path / 'wrong.ovpn').write_text(mismatch)
    for config, expected in (('client.ovpn', 'Initialization Sequence Completed'),
                             ('wrong.ovpn', 'certificate hash verification failed')):
        with (path / 'server.log').open('w') as server_log, (path / 'client.log').open('w') as client_log:
            server = subprocess.Popen([binary, '--config', 'server.ovpn'], cwd=path, stdout=server_log, stderr=subprocess.STDOUT)
            client_proc = None
            try:
                observed(path / 'server.log', 'UDPv4 link local', server)
                client_proc = subprocess.Popen([binary, '--config', config], cwd=path, stdout=client_log, stderr=subprocess.STDOUT)
                observed(path / 'client.log', expected, client_proc)
                if config == 'wrong.ovpn' and 'Initialization Sequence Completed' in (path / 'client.log').read_text(errors='replace'):
                    raise RuntimeError('incorrect fingerprint connected')
            finally:
                if client_proc is not None: terminate(client_proc)
                terminate(server)
    # The management test is intentionally isolated and does not authenticate
    # the socket peer by Windows PID. Production must do so before sending any
    # secret. No TUN, live SoftEther server, credential verifier or traffic.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(('127.0.0.1', 0)); management_port = probe.getsockname()[1]
    management_secret = 'M' * 48  # disposable test-only secret
    (path / 'mgmt-password').write_text(management_secret + '\n')
    (path / 'mgmt-password').chmod(0o600)
    managed = render_openvpn_config(cfg, management_credentials=True).replace('dev tun\n', 'dev null\n').replace(
        'route 198.18.0.0 255.255.255.0 vpn_gateway\n', '')
    managed += (f'cert client.crt\nkey client.key\nmanagement 127.0.0.1 {management_port} mgmt-password\n'
                'management-hold\nverb 3\n')
    if 'dummy-password' in managed or 'test@hub' in managed: raise RuntimeError('credentials embedded in managed config')
    (path / 'managed.ovpn').write_text(managed)
    with (path / 'server.log').open('w') as server_log, (path / 'client.log').open('w') as client_log:
        server = subprocess.Popen([binary, '--config', 'server.ovpn'], cwd=path, stdout=server_log, stderr=subprocess.STDOUT)
        client_proc = None
        try:
            observed(path / 'server.log', 'UDPv4 link local', server)
            client_proc = subprocess.Popen([binary, '--config', 'managed.ovpn'], cwd=path, stdout=client_log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 20
            channel = None
            while time.monotonic() < deadline:
                if client_proc.poll() is not None: raise RuntimeError('management OpenVPN exited')
                try:
                    channel = socket.create_connection(('127.0.0.1', management_port), timeout=.5)
                    break
                except OSError:
                    time.sleep(.05)
            if channel is None: raise RuntimeError('management port unavailable')
            machine = OpenVpnManagement(management_secret, cfg.login, cfg.password)
            received_credentials_request = False
            buffer = b''
            with channel:
                channel.settimeout(1)
                while time.monotonic() < deadline and machine.state != 'connected':
                    try: chunk = channel.recv(4096)
                    except socket.timeout: continue
                    if not chunk: raise RuntimeError('management socket closed')
                    buffer += chunk
                    if len(buffer) > 16384: raise RuntimeError('management message too long')
                    while buffer:
                        if buffer.startswith(b'ENTER PASSWORD:'):
                            line, buffer = 'ENTER PASSWORD:', buffer[len(b'ENTER PASSWORD:'):]
                        elif b'\n' in buffer:
                            raw, buffer = buffer.split(b'\n', 1)
                            line = raw.rstrip(b'\r').decode('utf-8')
                        else: break
                        if line == ">PASSWORD:Need 'Auth' username/password": received_credentials_request = True
                        for command in machine.feed(line): channel.sendall(command.encode('utf-8'))
                if machine.state != 'connected' or not received_credentials_request:
                    raise RuntimeError('management did not complete credential and state exchange')
        finally:
            if client_proc is not None: terminate(client_proc)
            terminate(server)
    print('OpenVPN management: authenticated, hold released and credentials supplied; null-device TLS only')

print('OpenVPN local null-device TLS: correct leaf accepted, wrong leaf rejected; no traffic tested')
