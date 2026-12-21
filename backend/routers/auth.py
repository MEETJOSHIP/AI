from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend import models, schemas
from backend.auth import (
    SESSION_COOKIE, clear_session_cookie, create_access_token, decode_token, get_current_user, hash_password,
    set_session_cookie, verify_password,
)
from backend.database import get_db
from backend.limiter import limiter
from backend.services import audit, detection

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _normalize_email(email: str) -> str:
    return email.strip().lower()


@router.post("/register", response_model=schemas.UserOut, status_code=201)
@limiter.limit("5/minute")
def register(request: Request, payload: schemas.UserCreate, db: Session = Depends(get_db)):
    email = _normalize_email(payload.email)
    if db.query(models.User).filter(models.User.email == email).first():
        raise HTTPException(status_code=400, detail="Email already registered")

    user = models.User(
        email=email,
        hashed_password=hash_password(payload.password),
        full_name=payload.full_name,
        role=models.Role.soc_analyst,
    )
    db.add(user)
    try:
        db.flush()
        audit.record(db, "auth.register", actor=user, target_type="user", target_id=user.id, request=request)
        db.commit()
    except IntegrityError:
        # Two concurrent registrations with the same email
        db.rollback()
        raise HTTPException(status_code=400, detail="Email already registered")
    db.refresh(user)
    return user


@router.post("/login", response_model=schemas.Token)
@limiter.limit("5/minute")
def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    email = _normalize_email(form_data.username)
    ip = audit.client_ip(request)
    user = db.query(models.User).filter(models.User.email == email).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        audit.record(db, "auth.login_failed", actor_email=email[:320], detail={"reason": "bad_credentials"}, request=request)
        detection.record_event(db, detection.LOGIN_FAILED, severity=models.Severity.low, src_ip=ip, username=email[:320],
                               message=f"Failed login for {email[:120]}")
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(data={"sub": user.email, "role": user.role.value})
    audit.record(db, "auth.login", actor=user, request=request)
    detection.record_event(db, detection.LOGIN_SUCCEEDED, src_ip=ip, username=user.email, message=f"Login for {user.email}")
    set_session_cookie(response, token)
    # access_token is for API clients using the Bearer scheme; the browser app relies on the cookie
    return {"access_token": token, "token_type": "bearer", "csrf_token": decode_token(token)["csrf"]}


@router.post("/logout", status_code=204)
def logout(request: Request, db: Session = Depends(get_db)):
    """Clears the session cookie. Works even if the session already expired."""
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        try:
            email = decode_token(token).get("sub")
        except Exception:  # expired or forged: nothing to record
            email = None
        user = db.query(models.User).filter(models.User.email == email).first() if email else None
        if user:
            audit.record(db, "auth.logout", actor=user, request=request)
            db.commit()
    response = Response(status_code=204)
    clear_session_cookie(response)
    return response


@router.get("/me", response_model=schemas.SessionOut)
def me(request: Request, current_user: models.User = Depends(get_current_user)):
    out = schemas.SessionOut.model_validate(current_user)
    out.csrf_token = getattr(request.state, "csrf_token", None)
    return out
