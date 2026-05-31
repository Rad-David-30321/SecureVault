# test_improvements.py
from static import generate_keypair, rsa_encrypt, rsa_decrypt, sign_file, verify_signature

# 1. Generate password-protected RSA keys
print("Generating password-protected RSA keys...")
keys = generate_keypair(key_size=2048, password="MySecretPassword123!")
print(f"Keys saved to: {keys['private_key_path']}")

# 2. Encrypt a file
print("\nEncrypting file...")
rsa_encrypt("test_input.txt", "encrypted/test.enc", keys['public_key_path'])

# 3. Sign the encrypted file
print("Signing encrypted file...")
signature = sign_file("encrypted/test.enc", keys['private_key_path'], password="MySecretPassword123!")
print(f"Signature saved to: {signature}")

# 4. Verify signature
print("Verifying signature...")
valid = verify_signature("encrypted/test.enc", signature, keys['public_key_path'])
print(f"Signature valid: {valid}")

# 5. Decrypt (requires password for private key)
print("\nDecrypting file...")
result = rsa_decrypt("encrypted/test.enc", "decrypted/output.txt", 
                     keys['private_key_path'], private_key_password="MySecretPassword123!")
print(f"Decrypted: {result['decrypted_size']} bytes")