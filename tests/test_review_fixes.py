"""Regression tests for problems found in the code review."""
import time

import pyotp

from dms.db import execute, query
from dms.release import release_overdue
from conftest import SECRETS, csrf_from, login, next_code


def _switch(app, user):
    with app.app_context():
        return query("SELECT * FROM switches s JOIN users u ON u.id = s.user_id WHERE u.username = ?",
                     (user,), one=True)


def test_unicode_digit_release_token_is_404_not_500(make_app):
    app = make_app(DEFENCE_SIGNED_LINKS=False)
    assert app.test_client().get("/release/%C2%B2").status_code == 404  # "²"


def test_stolen_cookie_stops_working_after_logout(client, app):
    login(client, app, "alice")
    stolen = client.get_cookie("session").value
    client.post("/logout", data={"csrf_token": csrf_from(client, "/dashboard")})
    attacker = app.test_client()
    attacker.set_cookie("session", stolen)
    assert attacker.get("/dashboard").status_code == 302


def test_contact_change_needs_fresh_totp_code(client, app):
    login(client, app, "alice")
    token = csrf_from(client, "/contact")
    form = {"contact_name": "Mallory", "contact_email": "mallory@evil.test", "interval_days": "1", "csrf_token": token}
    assert client.post("/contact", data=form).status_code == 401           # stolen session alone
    assert _switch(app, "alice")["contact_email"] == "carol@example.test"
    form["code"] = next_code(app, "alice")
    assert client.post("/contact", data=form).status_code == 302           # real owner with code
    assert _switch(app, "alice")["contact_email"] == "mallory@evil.test"


def test_timer_starts_when_switch_becomes_ready(client, app):
    token = csrf_from(client, "/register")
    client.post("/register", data={"username": "erin_test", "password": "Erin!Pass2026x", "csrf_token": token})
    with app.app_context():
        secret_enc = query("SELECT totp_secret_enc FROM users WHERE username='erin_test'", one=True)[0]
        from dms.crypto import decrypt
        secret = decrypt(secret_enc)
        execute("UPDATE switches SET last_checkin = '2026-01-01T00:00:00+00:00' WHERE user_id = "
                "(SELECT id FROM users WHERE username='erin_test')")
    now = int(time.time() // 30)
    client.post("/setup-2fa", data={"code": pyotp.TOTP(secret).at(now * 30), "csrf_token": csrf_from(client, "/setup-2fa")})
    client.post("/message", data={"message": "invented", "csrf_token": csrf_from(client, "/message")})
    assert _switch(app, "erin_test")["last_checkin"].startswith("2026-01-01")  # not ready yet: unchanged
    client.post("/contact", data={"contact_name": "Gina", "contact_email": "gina@example.test", "interval_days": "7",
                                  "code": pyotp.TOTP(secret).at((now + 1) * 30),
                                  "csrf_token": csrf_from(client, "/contact")})
    assert not _switch(app, "erin_test")["last_checkin"].startswith("2026-01-01")  # armed now: timer reset


def test_release_link_ignores_host_header(app):
    with app.app_context():
        execute("UPDATE switches SET last_checkin = '2026-01-01T00:00:00+00:00' WHERE user_id = "
                "(SELECT id FROM users WHERE username='alice')")
    with app.test_request_context(base_url="http://evil.test"):
        release_overdue()
    outbox = open(app.config["OUTBOX_FILE"]).read()
    assert "http://localhost:5000/release/" in outbox and "evil.test" not in outbox


def test_checkin_is_rate_limited(client, app):
    login(client, app, "alice")
    token = csrf_from(client, "/dashboard")
    codes = [client.post("/checkin", data={"code": "000000", "csrf_token": token}).status_code for _ in range(7)]
    assert codes[:5] == [302] * 5 and codes[5:] == [429, 429]
