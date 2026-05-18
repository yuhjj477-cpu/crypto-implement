from __future__ import annotations

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss


RSA_KEY_SIZE = 2048


def generate_rsa_key_pair(bits: int = RSA_KEY_SIZE) -> tuple[RSA.RsaKey, RSA.RsaKey]:
    """Generate an RSA private/public key pair."""
    if bits < RSA_KEY_SIZE:
        raise ValueError("Use at least a 2048-bit RSA key.")

    private_key = RSA.generate(bits)
    public_key = private_key.publickey()
    return private_key, public_key


def export_private_key(private_key: RSA.RsaKey, passphrase: str | None = None) -> bytes:
    """Export a private key as PEM, optionally encrypted with a passphrase."""
    if passphrase is None:
        return private_key.export_key(format="PEM")

    return private_key.export_key(
        format="PEM",
        passphrase=passphrase,
        pkcs=8,
        protection="scryptAndAES128-CBC",
    )


def export_public_key(public_key: RSA.RsaKey) -> bytes:
    """Export a public key as PEM."""
    return public_key.export_key(format="PEM")


def encrypt_rsa(public_key: RSA.RsaKey, plaintext: bytes) -> bytes:
    """Encrypt data with RSA-OAEP and SHA-256."""
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    return cipher.encrypt(plaintext)


def decrypt_rsa(private_key: RSA.RsaKey, ciphertext: bytes) -> bytes:
    """Decrypt RSA-OAEP ciphertext with the private key."""
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    return cipher.decrypt(ciphertext)


def sign_message(private_key: RSA.RsaKey, message: bytes) -> bytes:
    """Create an RSA-PSS signature for a message."""
    digest = SHA256.new(message)
    return pss.new(private_key).sign(digest)


def verify_signature(public_key: RSA.RsaKey, message: bytes, signature: bytes) -> bool:
    """Return True when an RSA-PSS signature matches the message."""
    digest = SHA256.new(message)
    verifier = pss.new(public_key)
    try:
        verifier.verify(digest, signature)
    except (ValueError, TypeError):
        return False
    return True
