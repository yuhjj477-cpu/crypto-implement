from __future__ import annotations

from src.crypto_algorithms.aes_cipher import decrypt_aes_gcm, encrypt_aes_gcm
from src.crypto_algorithms.rsa_cipher import (
    decrypt_rsa,
    encrypt_rsa,
    generate_rsa_key_pair,
    sign_message,
    verify_signature,
)
from src.crypto_algorithms.sha_hash import sha256_hex, sha512_hex


def main() -> None:
    message = b"Cryptography protects confidentiality, integrity, and authenticity."

    print("AES-256-GCM")
    aes_result = encrypt_aes_gcm(message)
    aes_plaintext = decrypt_aes_gcm(
        key=aes_result.key,
        nonce=aes_result.nonce,
        tag=aes_result.tag,
        ciphertext=aes_result.ciphertext,
    )
    print(f"  Ciphertext: {aes_result.ciphertext.hex()}")
    print(f"  Nonce:      {aes_result.nonce.hex()}")
    print(f"  Tag:        {aes_result.tag.hex()}")
    print(f"  Decrypted:  {aes_plaintext.decode()}")

    print("\nRSA-OAEP and RSA-PSS")
    private_key, public_key = generate_rsa_key_pair()
    encrypted = encrypt_rsa(public_key, message)
    decrypted = decrypt_rsa(private_key, encrypted)
    signature = sign_message(private_key, message)
    is_valid = verify_signature(public_key, message, signature)
    print(f"  Encrypted:           {encrypted.hex()[:96]}...")
    print(f"  Decrypted:           {decrypted.decode()}")
    print(f"  Signature is valid:  {is_valid}")

    print("\nSHA Hashes")
    print(f"  SHA-256: {sha256_hex(message)}")
    print(f"  SHA-512: {sha512_hex(message)}")


if __name__ == "__main__":
    main()
