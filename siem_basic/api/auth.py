from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer

from api.config import JWT_SECRET, TOKEN_MINUTES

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


def make_token(username, role):
    now = datetime.now(timezone.utc)
    data = {"sub": username, "role": role, "iat": now, "exp": now + timedelta(minutes=TOKEN_MINUTES)}
    return jwt.encode(data, JWT_SECRET, algorithm="HS256")


# Checks the token. Returns the data inside it, or stops the request with 401.
def read_token(credentials):
    try:
        # decode checks the signature AND that the token has not expired
        # algorithms=[...] is important: we only accept the algorithm we use ourselves
        return jwt.decode(credentials.credentials, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


# Used on endpoints that viewer AND admin may use
def viewer_access(credentials=Depends(bearer)):
    user = read_token(credentials)
    if user.get("role") not in ("viewer", "admin"):
        raise HTTPException(status_code=403, detail="No access")
    return user


# Used on endpoints that only admin may use. 403 = we know who you are, but you are not allowed.
def admin_access(credentials=Depends(bearer)):
    user = read_token(credentials)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return user
