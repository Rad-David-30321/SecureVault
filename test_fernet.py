"""
Quick self-test for fernet_cipher.py
Run: python test_fernet.py
"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))

from static.fernet_cipher import (
    encrypt_file, decrypt_file,
    encrypt_file_with_key, decrypt_file_with_key,
    generate_key,
)

PASS = "✅"
FAIL = "❌"

def test(label, ok):
    print(f"  {PASS if ok else FAIL}  {label}")
    return ok

results = []

with tempfile.TemporaryDirectory() as tmp:
    plaintext = b"Hello, SecureVault! \xde\xad\xbe\xef binary safe too."
    src   = os.path.join(tmp, "original.bin")
    enc   = os.path.join(tmp, "encrypted.fnt")
    dec   = os.path.join(tmp, "decrypted.bin")
    key_f = os.path.join(tmp, "test.key")

    with open(src, "wb") as f:
        f.write(plaintext)

    print("\n── Password-based mode ──────────────────────")

    # Encrypt
    meta = encrypt_file(src, enc, password="hunter2")
    results.append(test("encrypt_file() runs without error", True))
    results.append(test("encrypted file has FNTV magic",
        open(enc, "rb").read(4) == b"FNTV"))
    results.append(test("mode byte is 0x01 (password)",
        open(enc, "rb").read(5)[4:5] == b"\x01"))

    # Decrypt correct password
    dmeta = decrypt_file(enc, dec, password="hunter2")
    results.append(test("decrypt_file() with correct password",
        open(dec, "rb").read() == plaintext))

    # Wrong password should raise
    try:
        decrypt_file(enc, dec + ".bad", password="wrong")
        results.append(test("wrong password raises ValueError", False))
    except ValueError:
        results.append(test("wrong password raises ValueError", True))

    print("\n── Key-file mode ────────────────────────────")

    key = generate_key(save_path=key_f)
    results.append(test("generate_key() returns 44 bytes (base64)", len(key) == 44))
    results.append(test("key file written to disk", os.path.exists(key_f)))

    enc2 = os.path.join(tmp, "enc_key.fnt")
    dec2 = os.path.join(tmp, "dec_key.bin")
    encrypt_file_with_key(src, enc2, key=key)
    results.append(test("encrypt_file_with_key() runs", True))
    results.append(test("mode byte is 0x02 (key-file)",
        open(enc2, "rb").read(5)[4:5] == b"\x02"))

    decrypt_file_with_key(enc2, dec2, key=key)
    results.append(test("decrypt_file_with_key() recovers plaintext",
        open(dec2, "rb").read() == plaintext))

    # Wrong key
    wrong_key = generate_key()
    try:
        decrypt_file_with_key(enc2, dec2 + ".bad", key=wrong_key)
        results.append(test("wrong key raises ValueError", False))
    except ValueError:
        results.append(test("wrong key raises ValueError", True))

    print(f"\n{'─'*44}")
    passed = sum(results)
    print(f"  {passed}/{len(results)} tests passed\n")
    sys.exit(0 if passed == len(results) else 1)