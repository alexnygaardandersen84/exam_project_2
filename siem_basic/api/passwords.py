import hashlib
import hmac

import bcrypt

from api.config import PEPPER

"""
Hashing of passwords. We never save the password itself, only the hash.

  salt    random value, different for every password. bcrypt makes it and puts it inside the hash,
          so two users with the same password get two different hashes.
  pepper  one secret value for the whole app. It is kept in .env, NOT in the database.
  bcrypt  a SLOW hash on purpose. It makes guessing millions of passwords take too long.
          (SHA-256 is fast, so it is good for checking a file but bad for passwords.)
"""


# Mix the secret PEPPER into the password using HMAC-SHA256 (always 64 chars, under bcrypt's 72-byte limit)
def add_pepper(password):
    peppered = hmac.new(
        PEPPER.encode("utf-8"),
        password.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return peppered.encode("utf-8")


# Create a salted bcrypt hash to store safely in the database
def hash_password(password):
    salt = bcrypt.gensalt(rounds=12)
    password_hash = bcrypt.hashpw(add_pepper(password), salt)
    return password_hash.decode("utf-8")


# Check a typed password against the stored hash (returns True or False)
def verify_password(password, stored_hash):
    return bcrypt.checkpw(
        add_pepper(password),
        stored_hash.encode("utf-8"),
    )