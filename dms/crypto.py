"""Field-level encryption with Fernet (AES-128-CBC + HMAC-SHA256). Key lives in .env."""
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _fernet():
    return Fernet(current_app.config["FERNET_KEY"].encode())


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken:
        # Wrong key or tampered ciphertext: never return garbage, fail closed.
        current_app.logger.error("decrypt_failed")
        raise
