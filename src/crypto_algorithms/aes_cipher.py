from __future__ import annotations

from dataclasses import dataclass

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


AES_256_KEY_SIZE = 32
GCM_NONCE_SIZE = 12


@dataclass(frozen=True)
class AesGcmResult:
    key: bytes
    nonce: bytes
    ciphertext: bytes
    tag: bytes


def generate_aes_key() -> bytes:
    """Generate a fresh 256-bit AES key."""
    return get_random_bytes(AES_256_KEY_SIZE)


def encrypt_aes_gcm(plaintext: bytes, key: bytes | None = None) -> AesGcmResult:
    """Encrypt plaintext with AES-256-GCM.

    GCM provides confidentiality and integrity. The returned authentication tag
    must be supplied during decryption, otherwise tampering cannot be detected.
    """
    if key is None:
        key = generate_aes_key()
    _validate_aes_key(key)

    nonce = get_random_bytes(GCM_NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return AesGcmResult(key=key, nonce=nonce, ciphertext=ciphertext, tag=tag)


def decrypt_aes_gcm(key: bytes, nonce: bytes, tag: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-GCM ciphertext and verify its authentication tag."""
    _validate_aes_key(key)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


def _validate_aes_key(key: bytes) -> None:
    if len(key) != AES_256_KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key.")
