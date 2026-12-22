import pytest
from crypto_utils import (generate_aes256_key, encrypt_aes256_gcm,
    decrypt_aes256_gcm, sign_message, verify_signature, hash_password, verify_password)
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

def test_aes_gcm_roundtrip_and_tamper():
    key=generate_aes256_key()
    env=encrypt_aes256_gcm(key,b"hello",b"metadata")
    assert decrypt_aes256_gcm(key,env,b"metadata")==b"hello"
    with pytest.raises(Exception):
        decrypt_aes256_gcm(key,env,b"wrong metadata")

def test_aes_uses_fresh_nonce():
    key=generate_aes256_key()
    a=encrypt_aes256_gcm(key,b"same")
    b=encrypt_aes256_gcm(key,b"same")
    assert a["nonce"] != b["nonce"]

def test_rsa_pss_sign_verify():
    k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    priv=k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    pub=k.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    sig=sign_message(priv,b"hello")
    assert verify_signature(pub,b"hello",sig)
    assert not verify_signature(pub,b"hello!",sig)

def test_bcrypt_hash_and_verify():
    h=hash_password("correct horse battery staple",rounds=10)
    assert verify_password("correct horse battery staple",h)
    assert not verify_password("incorrect",h)
