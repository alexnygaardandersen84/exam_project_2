import os
from pathlib import Path

from dotenv import load_dotenv

"""
Secret settings for the API. The secrets are NOT written in the code and NOT saved in the database.
They live in the file .env (create it with: python -m api.make_env)

  PEPPER      a secret that is mixed into every password before it is hashed.
              If someone steals database.db they still cannot crack the hashes without it.
  JWT_SECRET  the key that signs the login tokens (JWT). Without it nobody can make a fake token.

.env must never be uploaded to GitHub (see .gitignore)
"""

# Read the .env file in this folder and put the values into the environment
load_dotenv(Path(__file__).parent.parent / ".env")   # .env lives in siem_basic/, one level up from api/

PEPPER = os.getenv("PEPPER")
JWT_SECRET = os.getenv("JWT_SECRET")

# How long a login token works before the user has to log in again
TOKEN_MINUTES = 30

if not PEPPER or not JWT_SECRET:
    raise RuntimeError("PEPPER or JWT_SECRET is missing. Run:  python -m api.make_env")
