"""
ChaCha20-Poly1305 Encryption/Decryption Module
A stream cipher + MAC combination designed by Daniel Bernstein.
Preferred over AES-GCM on systems without hardware AES acceleration.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


# Constants
SALT_SIZE = 32    # 256-bit salt
NONCE_SIZE = 12   # 96-bit nonce
KEY_SIZE = 32     # 256-bit key

# Scrypt parameters (RFC 7914 "interactive" profile)
SCRYPT_N = 2**17  # CPU/memory cost
SCRYPT_R = 8      # block size
SCRYPT_P = 1      # parallelisation


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key using Scrypt (memory-hard KDF)."""
    kdf = Scrypt(
        salt=salt,
        length=KEY_SIZE,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    )
    return kdf.derive(password.encode())


def encrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Encrypt a file using ChaCha20-Poly1305.

    File format:
        [4 bytes: magic "CCP1"]
        [32 bytes: Scrypt salt]
        [12 bytes: nonce]
        [ciphertext + 16-byte Poly1305 tag]
    """
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    chacha = ChaCha20Poly1305(key)
    ciphertext = chacha.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(b"CCP1")
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)

    return {
        "algorithm": "ChaCha20-Poly1305",
        "kdf": "Scrypt",
        "scrypt_N": SCRYPT_N,
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "original_size": len(plaintext),
        "encrypted_size": os.path.getsize(output_path),
    }


def decrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Decrypt a file encrypted with encrypt_file().
    Raises ValueError on wrong password or tampered data.
    """
    with open(input_path, "rb") as f:
        magic = f.read(4)
        if magic != b"CCP1":
            raise ValueError("Not a valid ChaCha20-encrypted file (bad magic bytes).")
        salt = f.read(SALT_SIZE)
        nonce = f.read(NONCE_SIZE)
        ciphertext = f.read()

    key = derive_key(password, salt)
    chacha = ChaCha20Poly1305(key)

    try:
        plaintext = chacha.decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Decryption failed: wrong password or file is corrupted/tampered.")

    with open(output_path, "wb") as f:
        f.write(plaintext)

    return {
        "algorithm": "ChaCha20-Poly1305",
        "decrypted_size": len(plaintext),
    }