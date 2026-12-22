"""Configuration. Secrets come from the environment (.env), never from code."""
import os
from datetime import timedelta


def _flag(name, default="on"):
    """Read an on/off defence toggle from the environment."""
    return os.environ.get(name, default).strip().lower() in ("1", "on", "true", "yes")


def build_config():
    """Build the config dict after .env has been loaded into the environment."""
    return dict(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        FERNET_KEY=os.environ.get("FERNET_KEY"),
        DATABASE=os.environ.get("DATABASE", "instance/dms.sqlite3"),
        LOG_FILE=os.environ.get("LOG_FILE", "instance/app.log"),
        OUTBOX_FILE=os.environ.get("OUTBOX_FILE", "instance/outbox.txt"),
        PUBLIC_BASE_URL=os.environ.get("PUBLIC_BASE_URL", "http://localhost:5000"),

        DEBUG=False,
        TESTING=False,
        MAX_CONTENT_LENGTH=16 * 1024,  # 16 KB is plenty for a sealed message

        # Secure session cookie
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Set to "on" when served over HTTPS. Plain http://localhost would drop a Secure cookie.
        SESSION_COOKIE_SECURE=_flag("SESSION_COOKIE_SECURE", "off"),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),

        RELEASE_LINK_MAX_AGE=int(os.environ.get("RELEASE_LINK_MAX_AGE", 7 * 24 * 3600)),
        LOGIN_RATE_LIMIT=os.environ.get("LOGIN_RATE_LIMIT", "5 per minute"),

        # ---- New-concept defence toggles (on = defended, off = vulnerable demo) ----
        DEFENCE_TOTP_LOGIN=_flag("DEFENCE_TOTP_LOGIN"),  # 2FA on login
        WTF_CSRF_ENABLED=_flag("DEFENCE_CSRF"),  # Flask-WTF CSRF tokens
        RATELIMIT_ENABLED=_flag("DEFENCE_RATE_LIMIT"),  # Flask-Limiter
        DEFENCE_SIGNED_LINKS=_flag("DEFENCE_SIGNED_LINKS"),  # itsdangerous expiring release links
        DEFENCE_SECURITY_HEADERS=_flag("DEFENCE_SECURITY_HEADERS"),  # CSP, X-Frame-Options, ...
        DEFENCE_RBAC=_flag("DEFENCE_RBAC"),  # admin role check

        RATELIMIT_STORAGE_URI="memory://",
        RATELIMIT_HEADERS_ENABLED=True,
    )
