"""Cross-cutting security: CSRF, rate limiter, headers, access decorators, safe logging."""
import functools
import logging
import re
from logging.handlers import RotatingFileHandler

from flask import abort, current_app, g, redirect, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address)


# ---------------------------------------------------------------- logging
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def clean(value, limit=64):
    """Strip control characters (CR/LF log injection) and truncate before logging."""
    return _CTRL.sub("?", str(value))[:limit]


def audit(event, **fields):
    """Structured security log. Never pass passwords, TOTP codes, messages or keys here."""
    parts = " ".join(f"{k}={clean(v)}" for k, v in fields.items())
    current_app.logger.info("event=%s ip=%s %s", event, clean(request.remote_addr), parts)


def setup_logging(app):
    if app.config.get("TESTING"):
        return
    handler = RotatingFileHandler(app.config["LOG_FILE"], maxBytes=200_000, backupCount=3)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    handler.setLevel(logging.INFO)
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)


# ---------------------------------------------------------------- headers
CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'"
)


def set_security_headers(response):
    if current_app.config["DEFENCE_SECURITY_HEADERS"]:
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        # no-referrer: the secret release token in /release/<token> must not leak via Referer
        response.headers["Referrer-Policy"] = "no-referrer"
    if g.get("user") is not None or request.path.startswith("/release/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------- access control
def load_user():
    from .db import query

    g.user = None
    uid = session.get("user_id")
    if uid is not None:
        user = query("SELECT id, username, role, session_epoch FROM users WHERE id = ?", (uid,), one=True)
        # Flask sessions are signed cookies kept by the browser, so clearing one on logout does not
        # stop a copied cookie. The epoch stored in the database does: logout bumps it.
        if user is None or session.get("epoch") != user["session_epoch"]:
            session.clear()
        else:
            g.user = user


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @functools.wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_app.config["DEFENCE_RBAC"] and g.user["role"] != "admin":
            audit("rbac_denied", user=g.user["username"], path=request.path)
            abort(403)
        return view(*args, **kwargs)

    return wrapped
