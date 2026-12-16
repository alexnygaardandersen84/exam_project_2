from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer

from api.config import JWT_SECRET, TOKEN_MINUTES
from api.users import ROLES

# Reads "Authorization: Bearer <token>" from incoming requests (and enables Authorize in /docs)
bearer = HTTPBearer()


def make_token(username, role):
    """Create a signed JWT token that expires after TOKEN_MINUTES."""
    now = datetime.now(timezone.utc) #Take the current time (now) and add 30 minutes to it (TOKEN_MINUTES)
    data = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_MINUTES),
    }
    return jwt.encode(data, JWT_SECRET, algorithm="HS256")


def read_token(credentials):
    """Verify the JWT signature and expiration date, or reject with 401."""
    try:
        return jwt.decode(credentials.credentials, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


def viewer_access(credentials=Depends(bearer)):
    """Allow any logged-in user with a valid role (viewer or admin)."""
    user = read_token(credentials)
    if user.get("role") not in ROLES:
        raise HTTPException(status_code=403, detail="No access")
    return user


def admin_access(credentials=Depends(bearer)):
    """Allow only users with the admin role."""
    user = read_token(credentials)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return user