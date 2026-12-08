"""Loopback-only HTTP fixture for the Windows service smoke test."""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    calls = 0

    def do_GET(self):
        if self.path == '/redirect-target':
            body = json.dumps([{'slug': 'wrong', 'name': 'RedirectEscaped', 'cidr': '10.93.0.0/24',
                                'protocols': ['wireguard']}]).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path != '/api/v1/networks':
            self.send_error(404)
            return
        type(self).calls += 1
        if type(self).calls == 3:
            self.send_error(503, 'test-only failure')
            return
        if type(self).calls > 3:
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{self.server.server_port}/redirect-target')
            self.end_headers()
            return
        body = json.dumps([{'slug': 'office', 'name': 'Office', 'cidr': '10.93.0.0/24',
                            'protocols': ['wireguard'], 'requires_password': True,
                            'agent_token': 'fixture-secret-must-not-leak'}]).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != '/api/v1/enroll':
            self.send_error(404)
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 1 <= length <= 4096:
                raise ValueError('bad length')
            request = json.loads(self.rfile.read(length))
            slug = request.get('network_slug')
            # The simplified GUI uses one access method; the CLI smoke still
            # exercises sending both credentials on its separate requests.
            expected_token = None if slug == 'office' else 'ci-invite'
            if (slug not in {'office', 'cli-office', 'uncertain'} or request.get('protocol') != 'wireguard'
                    or request.get('token') != expected_token or request.get('master_password') != 'ci-password'):
                raise ValueError('bad fixture request')
        except Exception:
            self.send_error(400)
            return
        slug = request['network_slug']
        if slug == 'uncertain':
            self.send_error(503, 'fixture-response-must-not-leak')
            return
        body = json.dumps({'network': {'slug': slug, 'name': 'Office' if slug == 'office' else 'CLI Office', 'cidr': '10.93.0.0/24'},
                           'member_id': 42 if slug == 'office' else 43, 'agent_token': 'ci-agent-secret',
                           'vpn_ip': '10.93.0.42' if slug == 'office' else '10.93.0.43',
                           'active_protocol': 'wireguard',
                           'configs': {'wireguard': {'protocol': 'wireguard', 'filename': 'office.conf',
                                                     'config': '[Interface]\nPrivateKey = ci-private-secret\n',
                                                     'description': 'fixture'}},
                           'protocol_info': {'wireguard': {'port': 51821, 'label': 'WireGuard',
                                                          'transport': 'udp', 'network_cidr': '10.93.0.0/24'}}}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
    Path(sys.argv[1]).write_text(str(server.server_port), encoding='ascii')
    server.serve_forever()
