from __future__ import annotations

import base64
import hashlib
import hmac
import os
from typing import Optional

from .deps import Fernet, HAS_CRYPTO, PBKDF2HMAC, default_backend, hashes

def mask_value(value: str, salt: str) -> Optional[str]:
    if value is None:
        return None
    digest = hmac.new(
        salt.encode("utf-8", errors="ignore"),
        str(value).encode("utf-8", errors="ignore"),
        hashlib.sha256,
    ).hexdigest()
    return f"masked:{digest[:16]}"

def ensure_dir(path: str) -> None:
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)

def derive_fernet_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=260_000,
        backend=default_backend(),
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

def encrypt_bytes(data: bytes, password: str) -> bytes:
    if not HAS_CRYPTO:
        raise RuntimeError("'cryptography' package is not installed.")
    salt = os.urandom(16)
    key  = derive_fernet_key(password, salt)
    ct   = Fernet(key).encrypt(data)
    return b"OWLENC2" + salt + ct

def decrypt_bytes(data: bytes, password: str) -> bytes:
    if not HAS_CRYPTO:
        raise RuntimeError("'cryptography' package is not installed.")
    if not data.startswith(b"OWLENC2"):
        raise ValueError("Not an OWLENC2 encrypted file.")
    salt = data[7:23]
    ct   = data[23:]
    key  = derive_fernet_key(password, salt)
    return Fernet(key).decrypt(ct)
