"""
AES-256-GCM Encryption/Decryption Module
Uses Authenticated Encryption with Associated Data (AEAD) for integrity verification.
"""

import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# Constants
SALT_SIZE = 32          # 256-bit salt for KDF
NONCE_SIZE = 12         # 96-bit nonce (recommended for GCM)
KEY_SIZE = 32           # 256-bit AES key
PBKDF2_ITERATIONS = 600_000  # OWASP 2023 recommendation


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from a password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode())


def encrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Encrypt a file using AES-256-GCM.

    File format:
        [4 bytes: magic "AESV"] [32 bytes: salt] [12 bytes: nonce] [ciphertext+tag]

    Returns metadata dict with salt, nonce (hex), and file sizes.
    """
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)  # includes 16-byte GCM tag

    with open(output_path, "wb") as f:
        f.write(b"AESV")          # magic header
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)

    return {
        "algorithm": "AES-256-GCM",
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "original_size": len(plaintext),
        "encrypted_size": os.path.getsize(output_path),
        "iterations": PBKDF2_ITERATIONS,
    }


def decrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Decrypt a file encrypted with encrypt_file().
    Raises ValueError on wrong password or tampered ciphertext.
    """
    with open(input_path, "rb") as f:
        magic = f.read(4)
        if magic != b"AESV":
            raise ValueError("Not a valid AES-encrypted file (bad magic bytes).")
        salt = f.read(SALT_SIZE)
        nonce = f.read(NONCE_SIZE)
        ciphertext = f.read()

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Decryption failed: wrong password or file is corrupted/tampered.")

    with open(output_path, "wb") as f:
        f.write(plaintext)

    return {
        "algorithm": "AES-256-GCM",
        "decrypted_size": len(plaintext),
    }