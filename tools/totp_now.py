"""Print the current TOTP code for a seeded test account (demo convenience only).

Usage: python tools/totp_now.py alice
Real users scan the QR code into an authenticator app instead.
"""
import os
import sys

import pyotp

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dms.db import SEED_USERS  # noqa: E402

name = sys.argv[1] if len(sys.argv) > 1 else "alice"
secrets_by_name = {u: s for u, _p, _r, s in SEED_USERS}
if name not in secrets_by_name:
    sys.exit(f"Unknown test account. Choose one of: {', '.join(secrets_by_name)}")
print(pyotp.TOTP(secrets_by_name[name]).now())
