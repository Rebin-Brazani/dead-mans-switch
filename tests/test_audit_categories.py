"""Checks for the five common AI-code weaknesses: secrets, authorization, client trust, injection, dependencies."""
import logging
import pathlib
import re

from dms.db import execute, query
from dms.release import release_overdue
from conftest import csrf_from, login

ROOT = pathlib.Path(__file__).resolve().parent.parent


# 1. Exposed secrets ------------------------------------------------------------------------
def test_no_real_secrets_in_example_env():
    text = (ROOT / ".env.example").read_text()
    assert re.search(r"^SECRET_KEY=change-me$", text, re.M)
    assert re.search(r"^FERNET_KEY=change-me$", text, re.M)


def test_no_secret_reaches_the_browser(client, app):
    login(client, app, "alice")
    pages = "".join(client.get(p).get_data(as_text=True) for p in ("/", "/dashboard", "/message", "/contact"))
    assert app.config["SECRET_KEY"] not in pages and app.config["FERNET_KEY"] not in pages
    assert "JBSWY3DPEHPK3PXPALICE" not in pages  # TOTP secret is only shown once, at setup


# 3. Trusting the client --------------------------------------------------------------------
def test_role_cannot_be_set_by_the_client(client, app):
    token = csrf_from(client, "/register")
    client.post("/register", data={"username": "mallory", "password": "Mallory!Pass2026", "role": "admin",
                                   "is_admin": "true", "csrf_token": token})
    with app.app_context():
        assert query("SELECT role FROM users WHERE username = 'mallory'", one=True)[0] == "user"


def test_server_rejects_values_the_form_would_never_send(client, app):
    login(client, app, "alice")
    token = csrf_from(client, "/message")
    assert client.post("/message", data={"message": "x" * 5000, "csrf_token": token}).status_code == 400
    r = client.post("/contact", data={"contact_name": "Carol", "contact_email": "carol@example.test",
                                      "interval_days": "0", "code": "123456", "csrf_token": token})
    assert r.status_code == 400


# 4. Injection ------------------------------------------------------------------------------
def test_stored_xss_in_message_is_escaped_on_the_contacts_page(make_app):
    app = make_app(DEFENCE_SIGNED_LINKS=False)
    c = app.test_client()
    login(c, app, "alice")
    c.post("/message", data={"message": "<img src=x onerror=alert(1)>", "csrf_token": csrf_from(c, "/message")})
    with app.app_context():
        execute("UPDATE switches SET last_checkin = '2026-01-01T00:00:00+00:00' WHERE user_id = "
                "(SELECT id FROM users WHERE username='alice')")
        sid = query("SELECT id FROM switches WHERE user_id = (SELECT id FROM users WHERE username='alice')", one=True)[0]
    with app.test_request_context():
        release_overdue()
    html = app.test_client().get(f"/release/{sid}").get_data(as_text=True)
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_sql_injection_in_contact_fields_is_rejected(client, app):
    login(client, app, "alice")
    token = csrf_from(client, "/contact")
    r = client.post("/contact", data={"contact_name": "x'); DROP TABLE users; --",
                                      "contact_email": "a@b.test", "interval_days": "7", "code": "123456",
                                      "csrf_token": token})
    assert r.status_code == 400
    with app.app_context():
        assert query("SELECT COUNT(*) FROM users", one=True)[0] == 3


def test_raw_login_input_is_not_logged(client, app, caplog):
    caplog.set_level(logging.INFO)
    token = csrf_from(client, "/login")
    client.post("/login", data={"username": "Alice!Pass2026", "password": "x", "csrf_token": token})
    assert "Alice!Pass2026" not in caplog.text and "user=(invalid)" in caplog.text


# 5. Dependencies ---------------------------------------------------------------------------
def test_every_third_party_import_is_pinned():
    pinned = {line.split("==")[0].lower() for line in (ROOT / "requirements.txt").read_text().splitlines() if "==" in line}
    import_to_pkg = {"flask": "flask", "werkzeug": "werkzeug", "flask_wtf": "flask-wtf", "flask_limiter": "flask-limiter",
                     "pyotp": "pyotp", "cryptography": "cryptography", "dotenv": "python-dotenv", "qrcode": "qrcode",
                     "itsdangerous": "itsdangerous", "click": "click"}
    used = set()
    for f in list((ROOT / "dms").glob("*.py")) + [ROOT / "run.py"]:
        used |= set(re.findall(r"^(?:from|import) ([a-z_]+)", f.read_text(), re.M))
    third_party = used & import_to_pkg.keys()
    assert {import_to_pkg[m] for m in third_party} <= pinned
