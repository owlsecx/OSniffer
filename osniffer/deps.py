from __future__ import annotations

# ── Optional: scapy ──────────────────────────────────────────────────────────
try:
    import scapy.all as scapy
    HAVE_SCAPY = True
except ImportError:
    scapy = None
    HAVE_SCAPY = False

try:
    from scapy.layers import http as scapy_http
    HAS_HTTP = True
except Exception:
    scapy_http = None
    HAS_HTTP = False

try:
    from scapy.layers.tls.handshake import TLSClientHello
    from scapy.layers.tls.record import TLS
    HAS_TLS = True
except Exception:
    TLSClientHello = None
    TLS = None
    HAS_TLS = False

# ── Optional: cryptography ────────────────────────────────────────────────────
try:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    from cryptography.fernet import Fernet
    HAS_CRYPTO = True
except Exception:
    PBKDF2HMAC = None
    hashes = None
    default_backend = None
    Fernet = None
    HAS_CRYPTO = False
