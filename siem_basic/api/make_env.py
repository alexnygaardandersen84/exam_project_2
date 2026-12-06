import secrets
from pathlib import Path

"""
Creates the .env file with two random secrets. Run it once (from the siem_basic folder):  python -m api.make_env

If .env already exists we stop. A new pepper would make every saved password useless.
If you work on two computers (Windows + the VM), they must use the SAME .env file.
"""

env_file = Path(__file__).parent.parent / ".env"   # .env lives in siem_basic/, one level up from api/

if env_file.exists():
    print(".env already exists - nothing changed.")
else:
    # token_hex(32) = 32 random bytes written as 64 hex characters
    env_file.write_text(f"PEPPER={secrets.token_hex(32)}\nJWT_SECRET={secrets.token_hex(32)}\n")
    print("Created .env with a new PEPPER and JWT_SECRET. Keep it secret.")
