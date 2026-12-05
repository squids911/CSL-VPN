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
        if type(self).calls == 2:
            self.send_error(503, 'test-only failure')
            return
        if type(self).calls > 2:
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

    def log_message(self, *_args):
        pass


with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
    Path(sys.argv[1]).write_text(str(server.server_port), encoding='ascii')
    server.serve_forever()
