import re
import time

import pyotp
import pytest
from cryptography.fernet import Fernet

from dms import create_app
from dms.db import SEED_USERS, init_db, query, seed_db
from dms.security import limiter

PASSWORDS = {u: p for u, p, _r, _s in SEED_USERS}
SECRETS = {u: s for u, _p, _r, s in SEED_USERS}


@pytest.fixture
def make_app(tmp_path):
    """Build a fresh app + seeded database. Pass config overrides to flip defences."""

    def _make(**overrides):
        config = {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-not-for-production",
            "FERNET_KEY": Fernet.generate_key().decode(),
            "DATABASE": str(tmp_path / "test.sqlite3"),
            "LOG_FILE": str(tmp_path / "app.log"),
            "OUTBOX_FILE": str(tmp_path / "outbox.txt"),
            "PUBLIC_BASE_URL": "http://localhost:5000",
            "LOGIN_RATE_LIMIT": "5 per minute",
            # all defences ON unless a test switches one off
            "DEFENCE_TOTP_LOGIN": True,
            "WTF_CSRF_ENABLED": True,
            "RATELIMIT_ENABLED": True,
            "DEFENCE_SIGNED_LINKS": True,
            "DEFENCE_SECURITY_HEADERS": True,
            "DEFENCE_RBAC": True,
        }
        config.update(overrides)
        app = create_app(config)
        with app.app_context():
            init_db()
            seed_db()
        limiter.reset()
        return app

    return _make


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def client(app):
    return app.test_client()


def csrf_from(client, url):
    html = client.get(url).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def next_code(app, username):
    """A valid TOTP code the server has not accepted yet (respects replay protection)."""
    with app.app_context():
        last = query("SELECT totp_last_step FROM users WHERE username = ?", (username,), one=True)[0]
    step = max(int(time.time() // 30), last + 1)
    return pyotp.TOTP(SECRETS[username]).at(step * 30)


def login(client, app, username, password=None, with_totp=True):
    password = password or PASSWORDS[username]
    token = csrf_from(client, "/login")
    resp = client.post("/login", data={"username": username, "password": password, "csrf_token": token})
    if with_totp and resp.status_code == 302 and resp.headers["Location"].endswith("/login/2fa"):
        token = csrf_from(client, "/login/2fa")
        resp = client.post("/login/2fa", data={"code": next_code(app, username), "csrf_token": token})
    return resp
