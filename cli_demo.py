"""Run a local demonstration of AES-GCM, RSA-PSS, and bcrypt."""
from pathlib import Path
from crypto_utils import *

out = Path("demo-output"); out.mkdir(exist_ok=True)
key = generate_aes256_key()
msg = b"RabTech cryptography demonstration - synthetic data"
aad = b"rabtech-demo-v1"
envelope = encrypt_aes256_gcm(key, msg, aad)
assert decrypt_aes256_gcm(key, envelope, aad) == msg
(out/"aes-envelope.json").write_text(__import__("json").dumps(envelope, indent=2))

generate_rsa_keypair(str(out/"rsa-private.pem"), str(out/"rsa-public.pem"), b"change-this-demo-passphrase")
private_pem=(out/"rsa-private.pem").read_bytes()
public_pem=(out/"rsa-public.pem").read_bytes()
signature=sign_message(private_pem, msg, b"change-this-demo-passphrase")
assert verify_signature(public_pem, msg, signature)
assert not verify_signature(public_pem, msg+b" changed", signature)
(out/"rsa-signature.b64").write_text(__import__("base64").b64encode(signature).decode())

password_hash=hash_password("Example-Only-Password-2026!", rounds=12)
assert verify_password("Example-Only-Password-2026!", password_hash)
assert not verify_password("wrong-password", password_hash)
(out/"bcrypt-hash.txt").write_bytes(password_hash+b"\\n")
print("PASS: AES-256-GCM encrypt/decrypt and authenticated envelope")
print("PASS: RSA-2048 PSS signature valid; modified message rejected")
print("PASS: bcrypt hash verifies correct password and rejects incorrect password")
print("WARNING: demo private key/passphrase are for local testing only; never deploy.")
