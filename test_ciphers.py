"""
Test script with cleaner imports using Claude's __init__.py
"""
import os

from static import (
    aes_encrypt, aes_decrypt,
    rsa_encrypt, rsa_decrypt, generate_keypair,
    chacha_encrypt, chacha_decrypt
)

def test_aes():
    print("\nTESTING AES-256-GCM")
    
    password = "MyStrongPassword123!"
    input_file = "test_input.txt"
    encrypted_file = "encrypted/test_aes.enc"
    decrypted_file = "decrypted/test_aes_decrypted.txt"
    
 
    with open(input_file, "w") as f:
        f.write("Secret message for AES!")
    
    result = aes_encrypt(input_file, encrypted_file, password)
    print(f"  Encrypted: {result['encrypted_size']} bytes")
    
    result2 = aes_decrypt(encrypted_file, decrypted_file, password)
    print(f"  Decrypted: {result2['decrypted_size']} bytes")
    
    with open(input_file, "r") as f:
        original = f.read()
    with open(decrypted_file, "r") as f:
        decrypted = f.read()
    
    print(f"✓ AES TEST {'PASSED' if original == decrypted else 'FAILED'}!")

def test_rsa():
    print("\nTESTING RSA HYBRID")
    
    keys = generate_keypair(key_size=2048, keys_dir="keys")
    print(f"  Keys generated: {keys['key_size']}-bit")
    
    input_file = "test_input.txt"
    encrypted_file = "encrypted/test_rsa.enc"
    decrypted_file = "decrypted/test_rsa_decrypted.txt"
    
    result = rsa_encrypt(input_file, encrypted_file, keys['public_key_path'])
    print(f"  Encrypted: {result['encrypted_size']} bytes")

    result2 = rsa_decrypt(encrypted_file, decrypted_file, keys['private_key_path'])
    print(f"  Decrypted: {result2['decrypted_size']} bytes")
    
    with open(input_file, "r") as f:
        original = f.read()
    with open(decrypted_file, "r") as f:
        decrypted = f.read()
    
    print(f"✓ RSA TEST {'PASSED' if original == decrypted else 'FAILED'}!")

def test_chacha():
    print("\nTESTING ChaCha20-Poly1305")
    
    password = "MyStrongPassword123!"
    input_file = "test_input.txt"
    encrypted_file = "encrypted/test_chacha.enc"
    decrypted_file = "decrypted/test_chacha_decrypted.txt"
    
    result = chacha_encrypt(input_file, encrypted_file, password)
    print(f"  Encrypted: {result['encrypted_size']} bytes")
    
    result2 = chacha_decrypt(encrypted_file, decrypted_file, password)
    print(f"  Decrypted: {result2['decrypted_size']} bytes")
    
    with open(input_file, "r") as f:
        original = f.read()
    with open(decrypted_file, "r") as f:
        decrypted = f.read()
    
    print(f"✓ ChaCha20 TEST {'PASSED' if original == decrypted else 'FAILED'}!")

if __name__ == "__main__":
    os.makedirs("encrypted", exist_ok=True)
    os.makedirs("decrypted", exist_ok=True)
    os.makedirs("keys", exist_ok=True)
    
    test_aes()
    test_rsa()
    test_chacha()
    
    print("\n✅ ALL TESTS COMPLETE!")