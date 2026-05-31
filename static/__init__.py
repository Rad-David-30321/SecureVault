"""SecureVault core encryption modules."""
from .aes_cipher import encrypt_file as aes_encrypt, decrypt_file as aes_decrypt
from .rsa_cipher import encrypt_file as rsa_encrypt, decrypt_file as rsa_decrypt, generate_keypair
from .chacha_cipher import encrypt_file as chacha_encrypt, decrypt_file as chacha_decrypt
from .signatures import sign_file, verify_signature, sign_encrypted_file
from .fernet_cipher import (
    encrypt_file          as fernet_encrypt,
    decrypt_file          as fernet_decrypt,
    encrypt_file_with_key as fernet_encrypt_with_key,
    decrypt_file_with_key as fernet_decrypt_with_key,
    generate_key          as fernet_generate_key,
     load_key as fernet_load_key,
)

__all__ = [
    "aes_encrypt", "aes_decrypt",
    "rsa_encrypt", "rsa_decrypt", "generate_keypair",
    "chacha_encrypt", "chacha_decrypt",
    "sign_file", "verify_signature", "sign_encrypted_file",
     # Fernet (AES-128-CBC + HMAC-SHA256)
    "fernet_encrypt", "fernet_decrypt",
    "fernet_encrypt_with_key", "fernet_decrypt_with_key",
    "fernet_generate_key", "fernet_load_key",
]