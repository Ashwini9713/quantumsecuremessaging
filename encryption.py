import base64
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os

# AES helper functions

def _derive_aes_key(key: str) -> bytes:
    """Derive a 256-bit AES key from the quantum key using SHA-256."""
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(key.encode())
    return digest.finalize()


def encrypt_message(message: str, key: str) -> str:
    """Encrypt a plaintext message using AES-256-CBC with a derived key.

    Returns the ciphertext encoded in base64 along with the IV.
    """
    aes_key = _derive_aes_key(key)
    iv = os.urandom(16)

    # pad message to block size
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(message.encode()) + padder.finalize()

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return base64.b64encode(iv + ciphertext).decode()


def decrypt_message(ciphertext: str, key: str) -> str:
    """Decrypt a base64-encoded ciphertext produced by encrypt_message."""
    try:
        data = base64.b64decode(ciphertext)
    except Exception:
        return "Decryption Error"

    iv = data[:16]
    actual_cipher = data[16:]

    aes_key = _derive_aes_key(key)

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(actual_cipher) + decryptor.finalize()

    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    try:
        plaintext = unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        return "Decryption Error"

    return plaintext.decode()

# old XOR implementation kept for reference or fallback
