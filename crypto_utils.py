"""Small educational cryptographic utilities using vetted libraries.

AES-GCM provides authenticated encryption. RSA-PSS provides signatures.
Passwords are hashed with bcrypt. Do not invent cryptographic primitives.
"""
from __future__ import annotations
import base64, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
import bcrypt

AES_KEY_BYTES = 32
GCM_NONCE_BYTES = 12

def generate_aes256_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)

def encrypt_aes256_gcm(key: bytes, plaintext: bytes, aad: bytes | None = None) -> dict:
    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    nonce = os.urandom(GCM_NONCE_BYTES)  # fresh random nonce for each encryption
    ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {"nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ciphertext_and_tag).decode()}

def decrypt_aes256_gcm(key: bytes, envelope: dict, aad: bytes | None = None) -> bytes:
    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    nonce = base64.b64decode(envelope["nonce"], validate=True)
    ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
    if len(nonce) != GCM_NONCE_BYTES:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)

def generate_rsa_keypair(private_path: str, public_path: str, password: bytes | None = None) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    encryption = (serialization.BestAvailableEncryption(password) if password
                  else serialization.NoEncryption())
    with open(private_path, "wb") as f:
        f.write(private_key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, encryption))
    with open(public_path, "wb") as f:
        f.write(private_key.public_key().public_bytes(serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
    if os.name != "nt":
        os.chmod(private_path, 0o600)

def sign_message(private_key_pem: bytes, message: bytes, password: bytes | None = None) -> bytes:
    key = serialization.load_pem_private_key(private_key_pem, password=password)
    return key.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())

def verify_signature(public_key_pem: bytes, message: bytes, signature: bytes) -> bool:
    key = serialization.load_pem_public_key(public_key_pem)
    try:
        key.verify(signature, message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        return True
    except Exception:
        return False

def hash_password(password: str, rounds: int = 12) -> bytes:
    if not 10 <= rounds <= 16:
        raise ValueError("bcrypt work factor must be between 10 and 16")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds))

def verify_password(password: str, stored_hash: bytes) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), stored_hash)
