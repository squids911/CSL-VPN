"""Криптография: хеши паролей, ключи WireGuard (X25519), подпись сессий."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# --------------------------------------------------------------------------- #
# Пароли: PBKDF2-HMAC-SHA256, хранится в формате pbkdf2_sha256$iter$salt$hash
# --------------------------------------------------------------------------- #
_PBKDF2_ITER = 210_000


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), _PBKDF2_ITER)
    return f"pbkdf2_sha256${_PBKDF2_ITER}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt, digest = stored.split("$", 3)
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(iters))
    return hmac.compare_digest(calc.hex(), digest)


# --------------------------------------------------------------------------- #
# WireGuard: Curve25519 (clamped) ключи, base64 как в wg(8)
# --------------------------------------------------------------------------- #
def wg_generate_keypair() -> tuple[str, str]:
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.b64encode(priv_raw).decode(), base64.b64encode(pub_raw).decode()


def wg_pubkey_from_private(priv_b64: str) -> str:
    raw = base64.b64decode(priv_b64)
    priv = X25519PrivateKey.from_private_bytes(raw)
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.b64encode(pub).decode()


def wg_psk() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def wg_validate_pubkey(b64: str) -> bool:
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception:
        return False
    if len(raw) != 32:
        return False
    try:
        X25519PublicKey.from_public_bytes(raw)
    except Exception:
        return False
    return True


# --------------------------------------------------------------------------- #
# Шифрование секретов «в покое» (PSK, пароли SoftEther) — AES-GCM c HKDF
# --------------------------------------------------------------------------- #
def _derive(master: str, purpose: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"cslvpn", info=purpose).derive(
        master.encode()
    )


def seal(master: str, value: str, purpose: bytes = b"secret") -> str:
    if not value:
        return ""
    key = _derive(master, purpose)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, value.encode(), purpose)
    return base64.urlsafe_b64encode(nonce + ct).decode()


def unseal(master: str, blob: str, purpose: bytes = b"secret") -> str:
    if not blob:
        return ""
    raw = base64.urlsafe_b64decode(blob.encode())
    key = _derive(master, purpose)
    return AESGCM(key).decrypt(raw[:12], raw[12:], purpose).decode()


# --------------------------------------------------------------------------- #
# Токены доступа клиентов (подписанные, без хранения состояния)
# --------------------------------------------------------------------------- #
def sign_payload(master: str, payload: str) -> str:
    sig = hmac.new(master.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{sig}"


def verify_payload(master: str, token: str) -> str | None:
    if "." not in token:
        return None
    payload, sig = token.rsplit(".", 1)
    expected = hmac.new(master.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return payload if hmac.compare_digest(sig, expected) else None


def safe_token(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)
