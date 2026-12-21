"""Authentication.

Browsers: login sets an httpOnly session cookie holding a signed JWT, so page scripts can never
read the token. Because a browser attaches the cookie automatically, every state-changing
request made with the cookie must also send the session's CSRF token in the `X-CSRF-Token`
header. The CSRF token is a random value stored inside the JWT; the frontend receives it from
the login and /me responses and keeps it in memory only.

API clients (scripts, Swagger "Authorize"): send `Authorization: Bearer <token>`. A header is
never attached automatically by a browser, so Bearer requests need no CSRF token.
"""
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from backend.database import get_db  # also loads backend/.env
from backend import models

SECRET_KEY = os.getenv("JWT_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError(
        "JWT_SECRET_KEY is not set. Copy backend/.env.example to backend/.env and set a long random value."
    )

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 8  # 8 hours

SESSION_COOKIE = "aegis_session"
CSRF_HEADER = "X-CSRF-Token"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").strip().lower() in ("1", "true", "yes")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# auto_error=False: a missing header is fine when the session cookie is present
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except ValueError:
        # Malformed hash or a password bcrypt refuses (> 72 bytes)
        return False


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    to_encode.setdefault("csrf", secrets.token_urlsafe(32))
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, secure=COOKIE_SECURE, samesite="lax")


def csrf_matches(sent: Optional[str], expected: Optional[str]) -> bool:
    if not sent or not expected:
        return False
    return hmac.compare_digest(sent.encode("utf-8"), expected.encode("utf-8"))


def get_current_user(
    request: Request,
    bearer_token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> models.User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    via_cookie = bearer_token is None
    token = bearer_token or request.cookies.get(SESSION_COOKIE)
    if not token:
        raise credentials_exception
    try:
        payload = decode_token(token)
    except jwt.PyJWTError:
        raise credentials_exception

    user_email = payload.get("sub")
    if not user_email:
        raise credentials_exception

    if via_cookie and request.method not in SAFE_METHODS:
        if not csrf_matches(request.headers.get(CSRF_HEADER), payload.get("csrf")):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token missing or invalid")

    user = db.query(models.User).filter(models.User.email == user_email).first()
    if user is None:
        raise credentials_exception
    request.state.csrf_token = payload.get("csrf")
    return user


def require_role(*roles: models.Role):
    def role_checker(user: models.User = Depends(get_current_user)) -> models.User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not enough permissions",
            )
        return user
    return role_checker
