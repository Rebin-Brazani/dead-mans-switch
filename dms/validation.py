"""Server-side allowlist validation. Anything not matching is rejected, never 'cleaned'."""
import re

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")
CONTACT_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z .'-]{0,49}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$")
TOTP_RE = re.compile(r"^[0-9]{6}$")
ALLOWED_INTERVALS = (1, 3, 7, 14, 30)
MESSAGE_MAX = 2000
PASSWORD_MIN, PASSWORD_MAX = 12, 128


def username(value):
    value = (value or "").strip()
    return value if USERNAME_RE.fullmatch(value) else None


def password(value):
    value = value or ""
    if not (PASSWORD_MIN <= len(value) <= PASSWORD_MAX):
        return None
    if not (re.search(r"[A-Za-z]", value) and re.search(r"[0-9]", value)):
        return None
    return value


def contact_name(value):
    value = (value or "").strip()
    return value if CONTACT_NAME_RE.fullmatch(value) else None


def email(value):
    value = (value or "").strip()
    return value if len(value) <= 254 and EMAIL_RE.fullmatch(value) else None


def interval(value):
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n in ALLOWED_INTERVALS else None


def totp_code(value):
    value = (value or "").strip().replace(" ", "")
    return value if TOTP_RE.fullmatch(value) else None


def message(value):
    value = (value or "").replace("\r\n", "\n")
    if not value.strip() or len(value) > MESSAGE_MAX:
        return None
    # Allow printable text plus newlines/tabs only.
    if any((ord(c) < 32 and c not in "\n\t") for c in value):
        return None
    return value
