"""Registration, login with TOTP second factor, logout."""
import base64
import io

import qrcode
import qrcode.image.svg
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from . import totp, validation
from .crypto import decrypt, encrypt
from .db import execute, get_db, iso, query, utcnow
from .security import audit, limiter

bp = Blueprint("auth", __name__)

# Used when the username does not exist, so a wrong username takes as long as a wrong password.
_DUMMY_HASH = generate_password_hash("not-a-real-password-0")


def _login_limit():
    return current_app.config["LOGIN_RATE_LIMIT"]


def create_user(username, password, role="user", totp_secret=None, confirmed=False):
    secret = totp_secret or totp.new_secret()
    now = iso(utcnow())
    uid = execute(
        "INSERT INTO users (username, password_hash, role, totp_secret_enc, totp_confirmed, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (username, generate_password_hash(password), role, encrypt(secret), 1 if confirmed else 0, now),
    )
    execute("INSERT INTO switches (user_id, last_checkin) VALUES (?, ?)", (uid, now))
    return uid


def _start_session(user_id):
    """Fresh session on privilege change (prevents session fixation)."""
    epoch = query("SELECT session_epoch FROM users WHERE id = ?", (user_id,), one=True)[0]
    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["epoch"] = epoch


def check_totp_for(user_id, code):
    """Verify a TOTP code for a user and record its time-step so it cannot be replayed."""
    user = query("SELECT totp_secret_enc, totp_last_step FROM users WHERE id = ?", (user_id,), one=True)
    if user is None or code is None:
        return False
    step = totp.verify(decrypt(user["totp_secret_enc"]), code, user["totp_last_step"])
    if step is None:
        return False
    # Conditional update = atomic: if two requests race with the same code, only one row update
    # succeeds, so the code still cannot be used twice.
    cur = get_db().execute("UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
                           (step, user_id, step))
    get_db().commit()
    return cur.rowcount == 1


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit(_login_limit, methods=["POST"])
def register():
    if request.method == "POST":
        username = validation.username(request.form.get("username"))
        password = validation.password(request.form.get("password"))
        if username is None or password is None:
            flash("Username: 3-20 lowercase letters, digits or _. Password: 12-128 characters with a letter and a digit.")
            return render_template("register.html"), 400
        if query("SELECT 1 FROM users WHERE username = ?", (username,), one=True):
            flash("That username is taken.")
            return render_template("register.html"), 400
        uid = create_user(username, password)
        audit("register", user=username)
        session.clear()
        session["setup_user_id"] = uid
        return redirect(url_for("auth.setup_2fa"))
    return render_template("register.html")


@bp.route("/setup-2fa", methods=["GET", "POST"])
@limiter.limit(_login_limit, methods=["POST"])
def setup_2fa():
    uid = session.get("setup_user_id")
    if uid is None:
        return redirect(url_for("auth.login"))
    user = query("SELECT id, username, totp_secret_enc FROM users WHERE id = ?", (uid,), one=True)
    if user is None:
        session.clear()
        return redirect(url_for("auth.login"))
    secret = decrypt(user["totp_secret_enc"])

    if request.method == "POST":
        if check_totp_for(uid, validation.totp_code(request.form.get("code"))):
            execute("UPDATE users SET totp_confirmed = 1 WHERE id = ?", (uid,))
            audit("totp_confirmed", user=user["username"])
            _start_session(uid)
            return redirect(url_for("switch.dashboard"))
        flash("That code is not valid. Check your authenticator app and try again.")

    uri = totp.provisioning_uri(secret, user["username"])
    buf = io.BytesIO()
    qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).save(buf)
    qr = "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()
    return render_template("setup_2fa.html", secret=secret, qr=qr)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(_login_limit, methods=["POST"])
def login():
    if request.method == "POST":
        username = validation.username(request.form.get("username"))
        password = request.form.get("password") or ""
        user = None
        if username is not None:
            user = query(
                "SELECT id, username, password_hash, totp_confirmed FROM users WHERE username = ?",
                (username,), one=True,
            )
        if user is None:
            check_password_hash(_DUMMY_HASH, password)
            # Log only a username that passed the allowlist: people sometimes type their password
            # into the username box, and raw input must never reach the log.
            audit("login_failed", user=username or "(invalid)")
            flash("Invalid username or password.")
            return render_template("login.html"), 401
        if not check_password_hash(user["password_hash"], password):
            audit("login_failed", user=user["username"])
            flash("Invalid username or password.")
            return render_template("login.html"), 401

        if not user["totp_confirmed"]:
            session.clear()
            session["setup_user_id"] = user["id"]
            return redirect(url_for("auth.setup_2fa"))

        if not current_app.config["DEFENCE_TOTP_LOGIN"]:
            # DEFENCE OFF: the password alone is enough.
            _start_session(user["id"])
            audit("login_ok_password_only", user=user["username"])
            return redirect(url_for("switch.dashboard"))

        session.clear()
        session["pre_2fa_user_id"] = user["id"]
        audit("login_password_ok", user=user["username"])
        return redirect(url_for("auth.login_2fa"))
    return render_template("login.html")


@bp.route("/login/2fa", methods=["GET", "POST"])
@limiter.limit(_login_limit, methods=["POST"])
def login_2fa():
    uid = session.get("pre_2fa_user_id")
    if uid is None:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        if check_totp_for(uid, validation.totp_code(request.form.get("code"))):
            _start_session(uid)
            audit("login_ok_2fa", user_id=uid)
            return redirect(url_for("switch.dashboard"))
        audit("login_2fa_failed", user_id=uid)
        flash("That code is not valid.")
        return render_template("login_2fa.html"), 401
    return render_template("login_2fa.html")


@bp.route("/logout", methods=["POST"])
def logout():
    uid = session.get("user_id")
    audit("logout", user_id=uid or "-")
    if g.user is not None:
        # Invalidate this and every other copy of the user's session cookie.
        execute("UPDATE users SET session_epoch = session_epoch + 1 WHERE id = ?", (g.user["id"],))
    session.clear()
    flash("You are logged out.")
    return redirect(url_for("auth.login"))
