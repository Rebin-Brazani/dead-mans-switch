"""TOTP helpers (RFC 6238) on top of pyotp, with replay protection."""
import hmac
import time

import pyotp

STEP = 30
WINDOW = 1  # accept the previous/next 30 s step for clock drift


def new_secret():
    return pyotp.random_base32()


def provisioning_uri(secret, username):
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="DeadMansSwitch (localhost)")


def verify(secret, code, last_step, now=None):
    """Return the matched time-step if the code is valid and newer than last_step, else None.

    Rejecting steps <= last_step means a code that was already used (e.g. shoulder-surfed
    or captured) cannot be replayed within its 30-90 s lifetime.
    """
    now = time.time() if now is None else now
    totp = pyotp.TOTP(secret)
    current = int(now // STEP)
    for step in range(current - WINDOW, current + WINDOW + 1):
        if step <= last_step:
            continue
        if hmac.compare_digest(totp.at(step * STEP), code):
            return step
    return None
