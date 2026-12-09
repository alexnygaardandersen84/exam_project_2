import secrets
from pathlib import Path

"""
Creates the .env file with two random secrets. Run it once (from the siem_basic folder):  python -m api.create_env

If .env already exists we stop. A new pepper would make every saved password useless.
If you work on two computers (Windows + the VM), they must use the SAME .env file.
"""

# The path to the .env file (it does not have to exist yet)
env_file = Path(__file__).parent.parent / ".env"   # .env lives in siem_basic/, one level up from api/

# Never overwrite an existing .env
if env_file.exists():
    print(".env already exists - nothing changed.")
else:
    # secrets is made for security, so the values cannot be guessed (random would not be safe here)
    # https://docs.python.org/3/library/secrets.html
    # token_hex(32) = 32 random bytes written as 64 hex characters
    # Each line is NAME=value. config.py reads the file with load_dotenv.
    env_file.write_text(f"PEPPER={secrets.token_hex(32)}\nJWT_SECRET={secrets.token_hex(32)}\n")
    print("Created .env with a new PEPPER and JWT_SECRET. Keep it secret.")