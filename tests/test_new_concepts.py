"""Before/after proofs for each new concept.

Each concept has two tests: defence OFF -> the attack works, defence ON -> it is blocked.
"""
from dms.db import execute, query
from dms.release import release_overdue
from conftest import csrf_from, login


def _contact_email(app, user):
    with app.app_context():
        return query("SELECT contact_email FROM switches s JOIN users u ON u.id = s.user_id WHERE u.username = ?",
                     (user,), one=True)[0]


def _release_alice(app):
    with app.app_context():
        execute("UPDATE switches SET last_checkin = '2026-01-01T00:00:00+00:00' "
                "WHERE user_id = (SELECT id FROM users WHERE username = 'alice')")
    with app.test_request_context():
        release_overdue()
    with app.app_context():
        return query("SELECT s.id FROM switches s JOIN users u ON u.id = s.user_id WHERE u.username='alice'", one=True)[0]


# ---------------------------------------------------------------- 1. TOTP two-factor login
# Attack: the attacker has alice's password (phished / reused) and tries to log in.

def test_totp_off_stolen_password_is_enough(make_app):
    app = make_app(DEFENCE_TOTP_LOGIN=False)
    c = app.test_client()
    r = login(c, app, "alice", with_totp=False)
    assert r.headers["Location"].endswith("/dashboard")
    assert c.get("/dashboard").status_code == 200  # attacker is in


def test_totp_on_stolen_password_is_not_enough(make_app):
    app = make_app(DEFENCE_TOTP_LOGIN=True)
    c = app.test_client()
    r = login(c, app, "alice", with_totp=False)
    assert r.headers["Location"].endswith("/login/2fa")
    assert c.get("/dashboard").status_code == 302  # still locked out
    token = csrf_from(c, "/login/2fa")
    assert c.post("/login/2fa", data={"code": "123456", "csrf_token": token}).status_code == 401


# ---------------------------------------------------------------- 2. CSRF tokens (Flask-WTF)
# Attack: alice is logged in and visits an evil page that auto-submits a form to /message,
# replacing her sealed message with the attacker's text (e.g. fake bank details for her contact).

FORGED = "Please pay my debts to account XX00 EVIL 1234 (forged by the attacker)"


def _forged_post(client):
    return client.post("/message", data={"message": FORGED})  # no csrf_token: attacker cannot read it


def _message(app, user):
    from dms.crypto import decrypt
    with app.app_context():
        raw = query("SELECT message_enc FROM switches s JOIN users u ON u.id = s.user_id WHERE u.username = ?",
                    (user,), one=True)[0]
        return decrypt(raw)


def test_csrf_off_forged_request_replaces_message(make_app):
    app = make_app(WTF_CSRF_ENABLED=False)
    c = app.test_client()
    login(c, app, "alice")
    _forged_post(c)
    assert _message(app, "alice") == FORGED


def test_csrf_on_forged_request_is_rejected(make_app):
    app = make_app(WTF_CSRF_ENABLED=True)
    c = app.test_client()
    login(c, app, "alice")
    r = _forged_post(c)
    assert r.status_code == 400
    assert "blue flowerpot" in _message(app, "alice")


# ---------------------------------------------------------------- 3. Rate limiting (Flask-Limiter)
# Attack: online brute force of passwords (or of the 6-digit TOTP code).

def _hammer_login(app, attempts=10):
    c = app.test_client()
    token = csrf_from(c, "/login")
    return [c.post("/login", data={"username": "alice", "password": f"guess-{i}", "csrf_token": token}).status_code
            for i in range(attempts)]


def test_rate_limit_off_allows_unlimited_guesses(make_app):
    codes = _hammer_login(make_app(RATELIMIT_ENABLED=False))
    assert codes == [401] * 10


def test_rate_limit_on_blocks_after_five_attempts(make_app):
    codes = _hammer_login(make_app(RATELIMIT_ENABLED=True))
    assert codes[:5] == [401] * 5
    assert set(codes[5:]) == {429}


def test_rate_limit_on_protects_totp_step(make_app):
    app = make_app(RATELIMIT_ENABLED=True, LOGIN_RATE_LIMIT="100 per minute")
    c = app.test_client()
    login(c, app, "alice", with_totp=False)
    app.config["LOGIN_RATE_LIMIT"] = "5 per minute"
    token = csrf_from(c, "/login/2fa")
    codes = [c.post("/login/2fa", data={"code": f"{i:06d}", "csrf_token": token}).status_code for i in range(8)]
    assert 429 in codes


# ---------------------------------------------------------------- 4. Signed, expiring release links (itsdangerous)
# Attack: guess /release/<n> to read other people's released messages (IDOR / enumeration).

def test_signed_links_off_released_message_can_be_guessed(make_app):
    app = make_app(DEFENCE_SIGNED_LINKS=False)
    sid = _release_alice(app)
    r = app.test_client().get(f"/release/{sid}")
    assert r.status_code == 200 and b"blue flowerpot" in r.data


def test_signed_links_on_guessing_and_tampering_fail(make_app):
    app = make_app(DEFENCE_SIGNED_LINKS=True)
    sid = _release_alice(app)
    c = app.test_client()
    assert c.get(f"/release/{sid}").status_code == 404
    link = open(app.config["OUTBOX_FILE"]).read().split("/release/")[1].split()[0]
    assert c.get(f"/release/{link}").status_code == 200          # the real link works
    tampered = link[:-2] + ("AA" if link[-2:] != "AA" else "BB")
    assert c.get(f"/release/{tampered}").status_code == 404      # signature check fails


def test_signed_links_on_expired_link_fails(make_app):
    app = make_app(DEFENCE_SIGNED_LINKS=True)
    _release_alice(app)
    link = open(app.config["OUTBOX_FILE"]).read().split("/release/")[1].split()[0]
    app.config["RELEASE_LINK_MAX_AGE"] = -1  # pretend the 7 days have passed
    assert app.test_client().get(f"/release/{link}").status_code == 404


# ---------------------------------------------------------------- 5. Security headers (CSP, X-Frame-Options)
# Attack: clickjacking: an evil page frames /dashboard invisibly and tricks a click.

def test_headers_off_page_can_be_framed(make_app):
    r = make_app(DEFENCE_SECURITY_HEADERS=False).test_client().get("/login")
    assert "X-Frame-Options" not in r.headers and "Content-Security-Policy" not in r.headers


def test_headers_on_framing_and_inline_script_blocked(make_app):
    r = make_app(DEFENCE_SECURITY_HEADERS=True).test_client().get("/login")
    assert r.headers["X-Frame-Options"] == "DENY"
    csp = r.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in csp and "script-src 'self'" in csp
    assert r.headers["Referrer-Policy"] == "no-referrer"


# ---------------------------------------------------------------- 6. Role-based access control
# Attack: a normal user browses to /admin and triggers a release sweep.

def test_rbac_off_normal_user_reaches_admin(make_app):
    app = make_app(DEFENCE_RBAC=False)
    c = app.test_client()
    login(c, app, "alice")
    assert c.get("/admin/").status_code == 200


def test_rbac_on_normal_user_gets_403_admin_gets_200(make_app):
    app = make_app(DEFENCE_RBAC=True)
    c = app.test_client()
    login(c, app, "alice")
    assert c.get("/admin/").status_code == 403
    token = csrf_from(c, "/dashboard")
    assert c.post("/admin/sweep", data={"csrf_token": token}).status_code == 403
    a = app.test_client()
    login(a, app, "admin")
    page = a.get("/admin/")
    assert page.status_code == 200
    assert b"blue flowerpot" not in page.data and b"carol@example.test" not in page.data
