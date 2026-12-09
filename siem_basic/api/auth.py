from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer

from api.config import JWT_SECRET, TOKEN_MINUTES
from api.users import ROLES

"""
Login tokens (JWT) and access control for the API.

How it works:
  1. The user sends username + password to POST /login
  2. If they are right, the API makes a token that says who the user is, the role, and when it ends.
     The token is signed with JWT_SECRET, so nobody can change it without us seeing.
  3. The user sends the token with every request:  Authorization: Bearer <token>
  4. viewer_access / admin_access check the token and the role before the endpoint runs.
"""

# HTTPBearer reads the Authorization header. It also gives us the Authorize button in Swagger.
bearer = HTTPBearer()


# Makes a token for a user who has logged in
def make_token(username, role):
    now = datetime.now(timezone.utc)
    # The data inside the token:
    #   sub = who the token is for (the username)    role = the role of the user
    #   iat = when the token was made                exp = when the token stops working
    # (sub, iat and exp are the standard names for these in a JWT, see RFC 7519)
    data = {"sub": username, "role": role, "iat": now, "exp": now + timedelta(minutes=TOKEN_MINUTES)}
    # encode signs the data with JWT_SECRET and gives back the token as text
    return jwt.encode(data, JWT_SECRET, algorithm="HS256")


# Checks the token. Returns the data inside it, or stops the request with 401.
def read_token(credentials):
    try:
        # decode checks the signature AND that the token has not expired
        # algorithms=[...] is important: we only accept the algorithm we use ourselves
        return jwt.decode(credentials.credentials, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        # Wrong signature, changed data, expired, or not a token at all. 401 = Unauthorized
        raise HTTPException(status_code=401, detail="Invalid or expired token")


# Used on endpoints that viewer AND admin may use
# Depends(bearer) makes FastAPI read the token from the Authorization header before this runs
def viewer_access(credentials=Depends(bearer)):
    user = read_token(credentials)
    # The role in the token must be one of the roles we know (viewer or admin)
    if user.get("role") not in ROLES:
        raise HTTPException(status_code=403, detail="No access")
    return user


# Used on endpoints that only admin may use. 403 = we know who you are, but you are not allowed.
# No endpoint uses this at the moment.
def admin_access(credentials=Depends(bearer)):
    user = read_token(credentials)
    # Only the role admin gets through
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return user