import os 
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Generating Secret Key 
key = os.random(32)

def encrypt_text(plaintext: str, key: bytes): 

    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(nonce,plaintext.encode(), None)

    return nonce, ciphertext

def decrypt_text(nonce: bytes, ciphertext: bytes, key: bytes):
    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    return plaintext.decode()