import unittest

from src.crypto_algorithms.aes_cipher import decrypt_aes_gcm, encrypt_aes_gcm
from src.crypto_algorithms.rsa_cipher import (
    decrypt_rsa,
    encrypt_rsa,
    generate_rsa_key_pair,
    sign_message,
    verify_signature,
)
from src.crypto_algorithms.sha_hash import sha256_hex, sha512_hex


class CryptoAlgorithmTests(unittest.TestCase):
    def test_aes_gcm_round_trip(self) -> None:
        plaintext = b"secret message"

        encrypted = encrypt_aes_gcm(plaintext)
        decrypted = decrypt_aes_gcm(
            encrypted.key,
            encrypted.nonce,
            encrypted.tag,
            encrypted.ciphertext,
        )

        self.assertNotEqual(plaintext, encrypted.ciphertext)
        self.assertEqual(plaintext, decrypted)

    def test_aes_gcm_rejects_tampered_ciphertext(self) -> None:
        plaintext = b"authenticated encryption"
        encrypted = encrypt_aes_gcm(plaintext)
        tampered = bytearray(encrypted.ciphertext)
        tampered[0] ^= 1

        with self.assertRaises(ValueError):
            decrypt_aes_gcm(
                encrypted.key,
                encrypted.nonce,
                encrypted.tag,
                bytes(tampered),
            )

    def test_rsa_round_trip_and_signature(self) -> None:
        plaintext = b"public key cryptography"
        private_key, public_key = generate_rsa_key_pair()

        ciphertext = encrypt_rsa(public_key, plaintext)
        decrypted = decrypt_rsa(private_key, ciphertext)
        signature = sign_message(private_key, plaintext)

        self.assertNotEqual(plaintext, ciphertext)
        self.assertEqual(plaintext, decrypted)
        self.assertTrue(verify_signature(public_key, plaintext, signature))
        self.assertFalse(verify_signature(public_key, b"changed", signature))

    def test_sha_known_digest(self) -> None:
        data = b"abc"

        self.assertEqual(
            sha256_hex(data),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            sha512_hex(data),
            "ddaf35a193617abacc417349ae204131"
            "12e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd"
            "454d4423643ce80e2a9ac94fa54ca49f",
        )


if __name__ == "__main__":
    unittest.main()
