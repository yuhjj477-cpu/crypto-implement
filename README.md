# Cryptography Algorithms Implementation

A small Python project that demonstrates three popular cryptography building blocks:

- AES-256-GCM for symmetric authenticated encryption and decryption.
- RSA-OAEP for public-key encryption and decryption.
- RSA-PSS for digital signatures.
- SHA-256 and SHA-512 for one-way hashing.

> Note: `PyCrypto` is no longer maintained. This project uses `pycryptodome`, the maintained drop-in replacement that still exposes the familiar `Crypto.*` modules.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

## Run the Demo

```bash
python main.py
```

You should see:

- AES ciphertext, nonce, tag, and decrypted plaintext.
- RSA encrypted/decrypted message.
- RSA signature verification result.
- SHA hash digests.

## Run Tests

```bash
python -m unittest discover -s tests
```

## OpenSSL Equivalents

Generate an RSA private key:

```bash
openssl genpkey -algorithm RSA -out private_key.pem -pkeyopt rsa_keygen_bits:2048
```

Extract the public key:

```bash
openssl rsa -pubout -in private_key.pem -out public_key.pem
```

Create a SHA-256 digest:

```bash
openssl dgst -sha256 message.txt
```

Encrypt a file with AES-256-CBC:

```bash
openssl enc -aes-256-cbc -salt -pbkdf2 -in message.txt -out message.enc -pass pass:demo-password
```

Decrypt the file:

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -in message.enc -out message.dec.txt -pass pass:demo-password
```

The Python code uses AES-GCM because it provides authenticated encryption. The `openssl enc` command is useful for simple file-encryption practice, but it does not expose every modern authenticated mode consistently across versions.

## Project Structure

```text
.
├── main.py
├── requirements.txt
├── src/
│   └── crypto_algorithms/
│       ├── aes_cipher.py
│       ├── rsa_cipher.py
│       └── sha_hash.py
└── tests/
    └── test_crypto_algorithms.py
```

## Security Notes

This repository is for learning. For production systems:

- Do not invent custom cryptographic protocols.
- Use established libraries and reviewed protocols such as TLS.
- Keep private keys secret and rotate them safely.
- Never reuse AES-GCM nonces with the same key.
- Prefer authenticated encryption modes such as GCM or EAX.
