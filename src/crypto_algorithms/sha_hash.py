from __future__ import annotations

import hashlib


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest as a hexadecimal string."""
    return hashlib.sha256(data).hexdigest()


def sha512_hex(data: bytes) -> str:
    """Return the SHA-512 digest as a hexadecimal string."""
    return hashlib.sha512(data).hexdigest()
