import secrets
from pathlib import Path

"""
Creates the .env file with two random secrets. Run it once (from the siem_basic folder):  python -m api.create_env

If .env already exists we stop. A new pepper would make every saved password useless.
If you work on two computers (Windows + Linux), they must use the SAME .env file.
"""

# Path to .env in the main project folder (run once with: python -m api.create_env)
env_file = Path(__file__).parent.parent / ".env"

# Stop if .env already exists so we do not overwrite the current PEPPER and break saved passwords
if env_file.exists():
    print(".env already exists - nothing changed.")
else:
    # Generate two random, cryptographically secure secrets and save them to .env
    # https://docs.python.org/3/library/secrets.html
    # token_hex(32) = 32 random bytes written as 64 hex characters
    # Each line is NAME=value. config.py reads the file with load_dotenv.
    pepper = secrets.token_hex(32)
    jwt_secret = secrets.token_hex(32)
    env_file.write_text(f"PEPPER={pepper}\nJWT_SECRET={jwt_secret}\n")
    print("Created .env with a new PEPPER and JWT_SECRET. Keep it secret.")