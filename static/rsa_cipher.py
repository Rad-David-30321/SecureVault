"""
RSA Hybrid Encryption/Decryption Module
Uses RSA-OAEP to encrypt a random AES-256-GCM session key.
Now with password-protected private keys!
"""

import os
import struct
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ── Key Generation (Updated with password protection) ─────────────────────

def generate_keypair(key_size: int = 2048, keys_dir: str = "keys", password: str = None) -> dict:
    """
    Generate an RSA keypair and save password-protected PEM files.
    
    Args:
        key_size: 2048 or 4096 bits
        keys_dir: Directory to save keys
        password: Password to encrypt private key (None = no encryption - NOT RECOMMENDED)
    """
    if key_size not in (2048, 4096):
        raise ValueError("key_size must be 2048 or 4096.")

    os.makedirs(keys_dir, exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    public_key = private_key.public_key()

    priv_path = os.path.join(keys_dir, f"rsa_{key_size}_private.pem")
    pub_path = os.path.join(keys_dir, f"rsa_{key_size}_public.pem")

    # Save PUBLIC key (always unencrypted)
    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    # Save PRIVATE key with password protection
    if password:
        encryption = serialization.BestAvailableEncryption(password.encode())
        print(f"✓ Private key encrypted with password (PBKDF2 + AES-256-CBC)")
    else:
        encryption = serialization.NoEncryption()
        print("⚠ WARNING: Private key saved WITHOUT encryption!")
    
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,  # PKCS#8 is more modern
            encryption_algorithm=encryption,
        ))

    return {
        "private_key_path": priv_path, 
        "public_key_path": pub_path, 
        "key_size": key_size,
        "password_protected": bool(password)
    }


def load_public_key(path: str):
    """Load RSA public key from PEM file"""
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_private_key(path: str, password: str = None):
    """
    Load RSA private key from password-protected PEM file.
    
    Args:
        path: Path to private key file
        password: Password to decrypt the key (if protected)
    """
    with open(path, "rb") as f:
        key_data = f.read()
    
    try:
        # Try to load with password if provided, or without if not
        if password:
            return serialization.load_pem_private_key(key_data, password=password.encode())
        else:
            return serialization.load_pem_private_key(key_data, password=None)
    except TypeError as e:
        if "password was not given" in str(e):
            raise ValueError("This private key is password-protected. Please provide the password.")
        raise
    except Exception as e:
        raise ValueError(f"Failed to load private key: Wrong password or corrupted file.")


# ── Hybrid Encrypt / Decrypt (Updated for password-protected keys) ─────────

def encrypt_file(input_path: str, output_path: str, public_key_path: str) -> dict:
    """
    Encrypt a file using RSA-OAEP + AES-256-GCM hybrid scheme.
    (Unchanged - encryption doesn't need password)
    """
    public_key = load_public_key(public_key_path)

    # Generate ephemeral AES-256 session key
    session_key = os.urandom(32)
    nonce = os.urandom(12)

    # Encrypt session key with RSA-OAEP-SHA256
    encrypted_session_key = public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    with open(input_path, "rb") as f:
        plaintext = f.read()

    aesgcm = AESGCM(session_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    esk_len = len(encrypted_session_key)

    with open(output_path, "wb") as f:
        f.write(b"RSAV")
        f.write(struct.pack(">H", esk_len))
        f.write(encrypted_session_key)
        f.write(nonce)
        f.write(ciphertext)

    return {
        "algorithm": "RSA-OAEP + AES-256-GCM",
        "original_size": len(plaintext),
        "encrypted_size": os.path.getsize(output_path),
        "session_key_size_bytes": esk_len,
    }


def decrypt_file(input_path: str, output_path: str, private_key_path: str, private_key_password: str = None) -> dict:
    """
    Decrypt a file encrypted with encrypt_file().
    Now supports password-protected private keys.
    """
    private_key = load_private_key(private_key_path, private_key_password)

    with open(input_path, "rb") as f:
        magic = f.read(4)
        if magic != b"RSAV":
            raise ValueError("Not a valid RSA-encrypted file (bad magic bytes).")
        esk_len = struct.unpack(">H", f.read(2))[0]
        encrypted_session_key = f.read(esk_len)
        nonce = f.read(12)
        ciphertext = f.read()

    session_key = private_key.decrypt(
        encrypted_session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    aesgcm = AESGCM(session_key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Decryption failed: wrong private key or file is corrupted/tampered.")

    with open(output_path, "wb") as f:
        f.write(plaintext)

    return {
        "algorithm": "RSA-OAEP + AES-256-GCM",
        "decrypted_size": len(plaintext),
    }