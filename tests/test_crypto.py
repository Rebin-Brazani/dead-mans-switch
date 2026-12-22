"""Secrets in config and an encrypted field (the sealed message)."""
import pytest
from cryptography.fernet import Fernet, InvalidToken

from dms.crypto import decrypt
from dms.db import query
from conftest import csrf_from, login


def test_sealed_message_is_encrypted_at_rest(client, app):
    login(client, app, "alice")
    token = csrf_from(client, "/message")
    client.post("/message", data={"message": "Top secret invented text 123", "csrf_token": token})
    with app.app_context():
        raw = query("SELECT s.message_enc FROM switches s JOIN users u ON u.id = s.user_id "
                    "WHERE u.username = 'alice'", one=True)[0]
        assert "Top secret" not in raw
        assert raw.startswith("gAAAAA")  # Fernet token
        assert decrypt(raw) == "Top secret invented text 123"


def test_totp_secret_is_encrypted_at_rest(app):
    with app.app_context():
        raw = query("SELECT totp_secret_enc FROM users WHERE username = 'alice'", one=True)[0]
    assert "JBSWY3DP" not in raw


def test_wrong_key_cannot_decrypt(make_app):
    app = make_app()
    with app.app_context():
        raw = query("SELECT message_enc FROM switches WHERE message_enc IS NOT NULL", one=True)[0]
        app.config["FERNET_KEY"] = Fernet.generate_key().decode()
        with pytest.raises(InvalidToken):
            decrypt(raw)


def test_app_refuses_to_start_without_secrets(make_app):
    with pytest.raises(RuntimeError):
        make_app(SECRET_KEY=None)
