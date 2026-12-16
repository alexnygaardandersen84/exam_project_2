from pathlib import Path

"""
Secret settings for the API. The secrets are NOT written in the code and NOT saved in the database.
They live in the file .env (create it with: python -m api.create_env)

  PEPPER      a secret that is mixed into every password before it is hashed. If someone steals database.db they still cannot crack the hashes without it.
  
  JWT_SECRET  the key that signs the login tokens (JWT). Without it nobody can make a fake token.

.env must never be uploaded to GitHub (see .gitignore)
"""

# Path to .env in the main project folder
env_file = Path(__file__).parent.parent / ".env"

if not env_file.exists():
    raise RuntimeError(".env is missing. Run: python -m api.create_env")

# Read each line in .env (format: KEY=value) and store it in a dictionary
settings = {}
with open(env_file, encoding="utf-8") as file:
    for line in file:
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            settings[key] = value

PEPPER = settings.get("PEPPER")
JWT_SECRET = settings.get("JWT_SECRET")

# How long a login token works (in minutes) before the user must log in again
TOKEN_MINUTES = 30

# Stop immediately if either secret is missing
if not PEPPER or not JWT_SECRET:
    raise RuntimeError("PEPPER or JWT_SECRET is missing. Run: python -m api.create_env")