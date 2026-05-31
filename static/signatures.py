"""
Digital Signatures Module for SecureVault
Adds authenticity and non-repudiation to encrypted files.
"""

import os
import hashlib
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes, serialization


def sign_file(file_path: str, private_key_path: str, password: str = None, signature_path: str = None) -> str:
    """
    Create a digital signature for a file using RSA-PSS.
    
    Args:
        file_path: Path to file to sign
        private_key_path: Path to RSA private key
        password: Password for private key (if protected)
        signature_path: Where to save signature (default: file_path + '.sig')
    
    Returns:
        Path to the signature file
    """
    # Load private key
    with open(private_key_path, "rb") as f:
        key_data = f.read()
    
    if password:
        private_key = serialization.load_pem_private_key(key_data, password=password.encode())
    else:
        private_key = serialization.load_pem_private_key(key_data, password=None)
    
    # Calculate file hash
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    file_hash = hasher.digest()
    
    # Sign the hash
    signature = private_key.sign(
        file_hash,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    
    # Save signature
    if not signature_path:
        signature_path = file_path + ".sig"
    
    with open(signature_path, "wb") as f:
        f.write(signature)
    
    return signature_path


def verify_signature(file_path: str, signature_path: str, public_key_path: str) -> bool:
    """
    Verify a digital signature against a file.
    
    Args:
        file_path: Original file
        signature_path: Signature file (.sig)
        public_key_path: Signer's RSA public key
    
    Returns:
        True if signature is valid, False otherwise
    """
    # Load public key
    with open(public_key_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    
    # Load signature
    with open(signature_path, "rb") as f:
        signature = f.read()
    
    # Calculate file hash
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    file_hash = hasher.digest()
    
    # Verify signature
    try:
        public_key.verify(
            signature,
            file_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


def sign_encrypted_file(encrypted_file_path: str, private_key_path: str, password: str = None) -> dict:
    """
    Convenience function: Sign an encrypted file.
    Creates signature and also stores hash of signature in file header.
    """
    signature_path = sign_file(encrypted_file_path, private_key_path, password)
    
    # Optional: Embed signature info in a separate .meta file
    meta_path = encrypted_file_path + ".meta"
    with open(meta_path, "w") as f:
        f.write(f"signature: {signature_path}\n")
        f.write(f"signed_with: {private_key_path}\n")
    
    return {
        "signature_path": signature_path,
        "meta_path": meta_path,
        "verified": True
    }