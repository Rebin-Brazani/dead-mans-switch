"""Hashed passwords, login + TOTP, secure session, logout."""
from dms.db import query
from conftest import csrf_from, login


def test_register_stores_hashed_password_and_requires_totp_setup(client, app):
    token = csrf_from(client, "/register")
    r = client.post("/register", data={"username": "erin_test", "password": "Erin!Pass2026x", "csrf_token": token})
    assert r.status_code == 302 and r.headers["Location"].endswith("/setup-2fa")
    with app.app_context():
        row = query("SELECT password_hash, totp_confirmed FROM users WHERE username = ?", ("erin_test",), one=True)
    assert "Erin!Pass2026x" not in row["password_hash"]
    assert row["password_hash"].startswith(("scrypt:", "pbkdf2:"))
    assert row["totp_confirmed"] == 0
    # Not logged in until the TOTP code is confirmed
    assert client.get("/dashboard").status_code == 302


def test_register_rejects_weak_password_and_bad_username(client):
    token = csrf_from(client, "/register")
    assert client.post("/register", data={"username": "Bad Name!", "password": "Good!Pass2026x", "csrf_token": token}).status_code == 400
    assert client.post("/register", data={"username": "frank", "password": "short1", "csrf_token": token}).status_code == 400


def test_login_full_flow_with_totp(client, app):
    r = login(client, app, "alice")
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard").status_code == 200


def test_wrong_password_and_unknown_user_get_same_message(client, app):
    r1 = login(client, app, "alice", password="wrong-password-1")
    r2 = login(client, app, "nobody", password="wrong-password-1")
    assert r1.status_code == r2.status_code == 401
    assert b"Invalid username or password." in r1.data and b"Invalid username or password." in r2.data


def test_sql_injection_in_login_does_not_bypass(client, app):
    r = login(client, app, "admin' OR '1'='1' --", password="' OR '1'='1")
    assert r.status_code == 401
    assert client.get("/dashboard").status_code == 302


def test_wrong_totp_code_is_rejected(client, app):
    token = csrf_from(client, "/login")
    client.post("/login", data={"username": "alice", "password": "Alice!Pass2026", "csrf_token": token})
    token = csrf_from(client, "/login/2fa")
    r = client.post("/login/2fa", data={"code": "000000", "csrf_token": token})
    assert r.status_code == 401
    assert client.get("/dashboard").status_code == 302


def test_session_cookie_flags(client, app):
    login(client, app, "alice")
    cookie = client.get_cookie("session")
    assert cookie.http_only
    assert cookie.same_site == "Lax"


def test_logout_clears_session_and_requires_post(client, app):
    login(client, app, "alice")
    assert client.get("/logout").status_code == 405  # no logout-by-link (CSRF-able GET)
    token = csrf_from(client, "/dashboard")
    client.post("/logout", data={"csrf_token": token})
    assert client.get("/dashboard").status_code == 302
