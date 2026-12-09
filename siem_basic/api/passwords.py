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


# Mixes the pepper into the password. We use HMAC for it. The result is always 64 characters,
# because bcrypt can only use the first 72 bytes of what it gets.
def add_pepper(password):
    # .encode() turns text into bytes, because hmac and bcrypt work with bytes
    # hmac.new(key, message, hash) mixes the pepper (the key) and the password (the message) with SHA-256
    # hexdigest() writes the result as 64 characters (letters and digits)
    # The last .encode() turns that text into bytes again, so bcrypt can take it
    return hmac.new(PEPPER.encode(), password.encode(), hashlib.sha256).hexdigest().encode()


# Makes the hash that we save in the database
def hash_password(password):
    # gensalt makes a new random salt. rounds=12 = how slow (and how safe) the hash is
    # hashpw gives bytes, and .decode() turns them into text so they can be saved in the database
    return bcrypt.hashpw(add_pepper(password), bcrypt.gensalt(rounds=12)).decode()


# Checks a password against the hash from the database. Gives True or False.
def verify_password(password, stored_hash):
    # checkpw reads the salt from the stored hash, hashes the password the same way and compares
    # The stored hash is text in the database, so .encode() makes it bytes again
    return bcrypt.checkpw(add_pepper(password), stored_hash.encode())