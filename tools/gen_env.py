"""Create a .env with fresh random secrets (run once). Refuses to overwrite an existing .env."""
import os
import secrets
import sys

from cryptography.fernet import Fernet

path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
if os.path.exists(path):
    sys.exit(".env already exists; delete it first if you really want new keys (old data becomes unreadable).")
example = open(path.replace(".env", ".env.example"), encoding="utf-8").read()
example = example.replace("SECRET_KEY=change-me", f"SECRET_KEY={secrets.token_hex(32)}")
example = example.replace("FERNET_KEY=change-me", f"FERNET_KEY={Fernet.generate_key().decode()}")
with open(path, "w", encoding="utf-8") as f:
    f.write(example)
print("Wrote .env with new SECRET_KEY and FERNET_KEY.")
