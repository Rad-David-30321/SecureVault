"""
Fernet Symmetric Encryption/Decryption Module
Fernet is a high-level, standards-based symmetric encryption scheme built into
the `cryptography` library. It combines AES-128-CBC + HMAC-SHA256 with
built-in token versioning and optional TTL (time-to-live) expiry.

Two modes are supported:
  1. Password-based  — derives the Fernet key via PBKDF2-HMAC-SHA256
  2. Key-file based  — generates/loads a raw 32-byte Fernet key stored as a .key file

Fernet token format (handled internally by the library):
  Version(1) | Timestamp(8) | IV(16) | Ciphertext(N) | HMAC(32)
"""

import os
import time
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import base64


# ── Constants ────────────────────────────────────────────────────────────────
SALT_SIZE = 16           # 128-bit salt (Fernet key is 128-bit AES)
PBKDF2_ITERATIONS = 600_000  # OWASP 2023 recommendation
FILE_MAGIC = b"FNTV"     # 4-byte magic header to identify our wrapper format


# ── Key helpers ───────────────────────────────────────────────────────────────

def generate_key(save_path: str = None) -> bytes:
    """
    Generate a fresh Fernet key (32 random bytes, URL-safe base64 encoded).
    Optionally save it to a .key file.

    Returns the raw key bytes (base64-encoded, as expected by Fernet).
    """
    key = Fernet.generate_key()
    if save_path:
        os.makedirs(os.path.dirname(save_path) if os.path.dirname(save_path) else ".", exist_ok=True)
        with open(save_path, "wb") as f:
            f.write(key)
    return key


def load_key(key_path: str) -> bytes:
    """Load a Fernet key from a .key file."""
    with open(key_path, "rb") as f:
        return f.read().strip()


def derive_key_from_password(password: str, salt: bytes) -> bytes:
    """
    Derive a Fernet-compatible key from a password using PBKDF2-HMAC-SHA256.
    Fernet requires exactly 32 bytes, URL-safe base64-encoded.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    raw_key = kdf.derive(password.encode())
    return base64.urlsafe_b64encode(raw_key)  # Fernet expects b64-encoded key


# ── Password-based Encrypt / Decrypt ─────────────────────────────────────────

def encrypt_file(input_path: str, output_path: str, password: str,
                 ttl: int = None) -> dict:
    """
    Encrypt a file using Fernet with a password-derived key.

    Wrapper file format:
        [4 bytes: magic "FNTV"]
        [1 byte:  mode — 0x01 = password-based]
        [16 bytes: PBKDF2 salt]
        [4 bytes:  ttl in seconds, big-endian uint32; 0 = no expiry]
        [Fernet token (variable length)]

    Args:
        input_path:  Path to the plaintext file.
        output_path: Path for the encrypted output file.
        password:    Passphrase used to derive the encryption key.
        ttl:         Optional time-to-live in seconds. If set, decryption
                     will fail after this many seconds (Fernet timestamp check).

    Returns:
        Metadata dict with algorithm details and file sizes.
    """
    salt = os.urandom(SALT_SIZE)
    key = derive_key_from_password(password, salt)
    f = Fernet(key)

    with open(input_path, "rb") as fh:
        plaintext = fh.read()

    token = f.encrypt(plaintext)

    ttl_value = ttl if ttl is not None else 0

    with open(output_path, "wb") as fh:
        fh.write(FILE_MAGIC)
        fh.write(b"\x01")                                  # mode: password
        fh.write(salt)
        fh.write(ttl_value.to_bytes(4, "big"))
        fh.write(token)

    return {
        "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "salt_hex": salt.hex(),
        "ttl_seconds": ttl_value if ttl_value > 0 else "none",
        "original_size": len(plaintext),
        "encrypted_size": os.path.getsize(output_path),
    }


def decrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Decrypt a file encrypted with encrypt_file() (password mode).

    Raises:
        ValueError: wrong password, corrupted file, or expired TTL.
    """
    with open(input_path, "rb") as fh:
        magic = fh.read(4)
        if magic != FILE_MAGIC:
            raise ValueError("Not a valid Fernet-encrypted file (bad magic bytes).")
        mode = ord(fh.read(1))
        if mode != 0x01:
            raise ValueError("Expected password mode (0x01); got key-file mode. Use decrypt_file_with_key().")
        salt = fh.read(SALT_SIZE)
        ttl_value = int.from_bytes(fh.read(4), "big")
        token = fh.read()

    key = derive_key_from_password(password, salt)
    f = Fernet(key)

    try:
        if ttl_value > 0:
            plaintext = f.decrypt(token, ttl=ttl_value)
        else:
            plaintext = f.decrypt(token)
    except InvalidToken:
        raise ValueError(
            "Decryption failed: wrong password, tampered ciphertext, or token has expired."
        )

    with open(output_path, "wb") as fh:
        fh.write(plaintext)

    return {
        "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
        "decrypted_size": len(plaintext),
        "ttl_enforced": ttl_value > 0,
    }


# ── Key-file Encrypt / Decrypt ────────────────────────────────────────────────

def encrypt_file_with_key(input_path: str, output_path: str, key: bytes,
                          ttl: int = None) -> dict:
    """
    Encrypt a file using a pre-generated Fernet key.

    Wrapper file format:
        [4 bytes: magic "FNTV"]
        [1 byte:  mode — 0x02 = key-file]
        [4 bytes:  ttl in seconds, big-endian uint32; 0 = no expiry]
        [Fernet token]
    """
    f = Fernet(key)

    with open(input_path, "rb") as fh:
        plaintext = fh.read()

    token = f.encrypt(plaintext)
    ttl_value = ttl if ttl is not None else 0

    with open(output_path, "wb") as fh:
        fh.write(FILE_MAGIC)
        fh.write(b"\x02")                          # mode: key-file
        fh.write(ttl_value.to_bytes(4, "big"))
        fh.write(token)

    return {
        "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
        "mode": "key-file",
        "ttl_seconds": ttl_value if ttl_value > 0 else "none",
        "original_size": len(plaintext),
        "encrypted_size": os.path.getsize(output_path),
    }


def decrypt_file_with_key(input_path: str, output_path: str, key: bytes) -> dict:
    """
    Decrypt a file encrypted with encrypt_file_with_key().
    """
    with open(input_path, "rb") as fh:
        magic = fh.read(4)
        if magic != FILE_MAGIC:
            raise ValueError("Not a valid Fernet-encrypted file (bad magic bytes).")
        mode = ord(fh.read(1))
        if mode != 0x02:
            raise ValueError("Expected key-file mode (0x02); got password mode. Use decrypt_file().")
        ttl_value = int.from_bytes(fh.read(4), "big")
        token = fh.read()

    f = Fernet(key)

    try:
        if ttl_value > 0:
            plaintext = f.decrypt(token, ttl=ttl_value)
        else:
            plaintext = f.decrypt(token)
    except InvalidToken:
        raise ValueError(
            "Decryption failed: wrong key, tampered ciphertext, or token has expired."
        )

    with open(output_path, "wb") as fh:
        fh.write(plaintext)

    return {
        "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
        "decrypted_size": len(plaintext),
        "ttl_enforced": ttl_value > 0,
    }