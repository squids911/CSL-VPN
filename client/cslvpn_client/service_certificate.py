"""Bounded, single-certificate PEM handling for tunnel configuration.

This checks encoding only, not X.509 structure, expiry or trust. A VPN engine
must validate the certificate and authenticate the peer before exposing secrets.
"""
import base64
import binascii
import hashlib
import re


def certificate_der(pem):
    if type(pem) is not str or len(pem) > 12000:
        raise ValueError('invalid server certificate')
    lines = pem.splitlines()
    if (len(lines) < 3 or len(lines) > 100 or lines[0] != '-----BEGIN CERTIFICATE-----'
            or lines[-1] != '-----END CERTIFICATE-----'
            or any(not re.fullmatch(r'[A-Za-z0-9+/=]{1,76}', line) for line in lines[1:-1])):
        raise ValueError('invalid server certificate')
    try:
        der = base64.b64decode(''.join(lines[1:-1]), validate=True)
    except (ValueError, binascii.Error):
        raise ValueError('invalid server certificate') from None
    if not der or len(der) > 8192:
        raise ValueError('invalid server certificate')
    return der


def certificate_fingerprint(pem):
    digest = hashlib.sha256(certificate_der(pem)).hexdigest().upper()
    return ':'.join(digest[i:i + 2] for i in range(0, len(digest), 2))
