"""
Test Fernet encryption integration
Run this from D:\DigitalSecurity\securevault
"""

import sys
import os

# Add the current directory to path so Python can find the static module
sys.path.insert(0, os.path.dirname(__file__))

from static import (
    fernet_encrypt, fernet_decrypt,
    fernet_encrypt_with_key, fernet_decrypt_with_key,
    fernet_generate_key, fernet_load_key
)

def test_fernet_password_mode():
    print("\n" + "="*50)
    print("Testing Fernet (Password Mode)")
    print("="*50)
    
    # Create test file
    test_file = "fernet_test.txt"
    encrypted_file = "encrypted/fernet_test.enc"
    decrypted_file = "decrypted/fernet_test_decrypted.txt"
    
    with open(test_file, "w") as f:
        f.write("Secret message for Fernet encryption with password!")
    
    # Encrypt with password
    password = "MyFernetPassword123!"
    result = fernet_encrypt(test_file, encrypted_file, password, ttl=3600)
    print(f"✓ Encrypted: {result['encrypted_size']} bytes")
    print(f"  TTL: {result['ttl_seconds']}")
    print(f"  Salt: {result['salt_hex'][:16]}...")
    
    # Decrypt with password
    result2 = fernet_decrypt(encrypted_file, decrypted_file, password)
    print(f"✓ Decrypted: {result2['decrypted_size']} bytes")
    
    # Verify
    with open(test_file, "r") as f:
        original = f.read()
    with open(decrypted_file, "r") as f:
        decrypted = f.read()
    
    if original == decrypted:
        print("✓ Fernet password mode TEST PASSED!")
    else:
        print("✗ Fernet password mode TEST FAILED!")

def test_fernet_key_mode():
    print("\n" + "="*50)
    print("Testing Fernet (Key File Mode)")
    print("="*50)
    
    # Generate key
    key_file = "keys/fernet_test.key"
    os.makedirs("keys", exist_ok=True)
    key = fernet_generate_key(save_path=key_file)
    print(f"✓ Generated key: {key_file}")
    print(f"  Key: {key.decode()[:20]}...")
    
    # Create test file
    test_file = "fernet_key_test.txt"
    encrypted_file = "encrypted/fernet_key_test.enc"
    decrypted_file = "decrypted/fernet_key_test_decrypted.txt"
    
    with open(test_file, "w") as f:
        f.write("Secret message for Fernet with key file!")
    
    # Encrypt with key
    result = fernet_encrypt_with_key(test_file, encrypted_file, key)
    print(f"✓ Encrypted: {result['encrypted_size']} bytes")
    
    # Load and decrypt with key
    loaded_key = fernet_load_key(key_file)
    result2 = fernet_decrypt_with_key(encrypted_file, decrypted_file, loaded_key)
    print(f"✓ Decrypted: {result2['decrypted_size']} bytes")
    
    # Verify
    with open(test_file, "r") as f:
        original = f.read()
    with open(decrypted_file, "r") as f:
        decrypted = f.read()
    
    if original == decrypted:
        print("✓ Fernet key mode TEST PASSED!")
    else:
        print("✗ Fernet key mode TEST FAILED!")

def test_fernet_ttl():
    print("\n" + "="*50)
    print("Testing Fernet TTL (Time-to-Live)")
    print("="*50)
    
    test_file = "ttl_test.txt"
    encrypted_file = "encrypted/ttl_test.enc"
    
    with open(test_file, "w") as f:
        f.write("This token will expire in 2 seconds!")
    
    # Encrypt with 2 second TTL
    password = "TTLTestPassword"
    fernet_encrypt(test_file, encrypted_file, password, ttl=2)
    print("✓ Encrypted with 2 second TTL")
    
    # Decrypt immediately (should work)
    decrypted_file = "decrypted/ttl_test_immediate.txt"
    result = fernet_decrypt(encrypted_file, decrypted_file, password)
    print(f"✓ Immediate decryption successful: {result['decrypted_size']} bytes")
    
    # Wait 3 seconds and try again
    print("  Waiting 3 seconds for token to expire...")
    import time
    time.sleep(3)
    
    try:
        fernet_decrypt(encrypted_file, "decrypted/ttl_test_expired.txt", password)
        print("✗ ERROR: Decrypted expired token (should have failed!)")
    except ValueError as e:
        print(f"✓ Correctly rejected expired token: {str(e)[:50]}...")

def test_wrong_password():
    print("\n" + "="*50)
    print("Testing Wrong Password Handling")
    print("="*50)
    
    test_file = "wrong_pw_test.txt"
    encrypted_file = "encrypted/wrong_pw_test.enc"
    
    with open(test_file, "w") as f:
        f.write("Testing wrong password")
    
    # Encrypt with correct password
    correct_password = "CorrectPassword123"
    fernet_encrypt(test_file, encrypted_file, correct_password)
    print("✓ Encrypted with correct password")
    
    # Try to decrypt with wrong password
    try:
        fernet_decrypt(encrypted_file, "decrypted/wrong_pw_output.txt", "WrongPassword")
        print("✗ ERROR: Decrypted with wrong password!")
    except ValueError as e:
        print(f"✓ Correctly rejected wrong password: {str(e)[:50]}...")

if __name__ == "__main__":
    # Create necessary directories
    os.makedirs("encrypted", exist_ok=True)
    os.makedirs("decrypted", exist_ok=True)
    os.makedirs("keys", exist_ok=True)
    
    print("\n" + "🔐 FERNET INTEGRATION TEST SUITE 🔐".center(50))
    
    # Run tests
    test_fernet_password_mode()
    test_fernet_key_mode()
    test_fernet_ttl()
    test_wrong_password()
    
    print("\n" + "="*50)
    print("✅ ALL FERNET TESTS COMPLETE!")
    print("="*50)
    print("\nYour project now supports 4 encryption algorithms:")
    print("  1. AES-256-GCM")
    print("  2. ChaCha20-Poly1305")
    print("  3. RSA Hybrid (2048/4096-bit)")
    print("  4. Fernet (AES-128-CBC + HMAC-SHA256)")
    print("\nFernet features:")
    print("  ✓ Password-based encryption")
    print("  ✓ Key-file based encryption")
    print("  ✓ Time-to-Live (TTL) token expiry")
    print("  ✓ Built-in authentication")