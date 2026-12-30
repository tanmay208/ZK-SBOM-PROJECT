from datetime import datetime, timedelta, timezone
import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from shared.database import get_session, set_session_tenant_user_id
from shared.logging import audit_log
from shared.models.user import User
from shared.auth import (
    verify_password,
    verify_dummy_password,
    get_password_hash,
    create_access_token,
    get_current_user,
    ACCESS_TOKEN_EXPIRE_MINUTES,
)
from shared.rate_limit import extract_client_ip
from shared.security import login_rate_limiter, register_rate_limiter

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


@router.post("/login")
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_session)):
    login_rate_limiter.check(request, account_identifier=form_data.username)
    client_ip = extract_client_ip(request)
    bind = db.get_bind() if callable(getattr(db, "get_bind", None)) else None
    if bind is not None and bind.dialect.name == "postgresql":
        row = db.execute(
            text(
                "SELECT id, username, hashed_password, role, is_active "
                "FROM app_security.authenticate_user_record(:username)"
            ),
            {"username": form_data.username},
        ).mappings().first()
        user_obj = row
    else:
        user_obj = db.query(User).filter(User.username == form_data.username).first()

    if not user_obj:
        # Constant-time dummy verification to protect against account enumeration
        verify_dummy_password(form_data.password)
        request.state._audit_logged = True
        audit_log("auth_service", "login_failed", "Unknown username", outcome="denied", source_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    hashed_pw = user_obj["hashed_password"] if isinstance(user_obj, dict) or hasattr(user_obj, "__getitem__") else user_obj.hashed_password
    is_active = user_obj["is_active"] if isinstance(user_obj, dict) or hasattr(user_obj, "__getitem__") else user_obj.is_active
    uname = user_obj["username"] if isinstance(user_obj, dict) or hasattr(user_obj, "__getitem__") else user_obj.username
    urole = user_obj["role"] if isinstance(user_obj, dict) or hasattr(user_obj, "__getitem__") else user_obj.role
    uid_val = user_obj["id"] if isinstance(user_obj, dict) or hasattr(user_obj, "__getitem__") else user_obj.id

    if not verify_password(form_data.password, hashed_pw):
        request.state._audit_logged = True
        audit_log(
            "auth_service",
            "login_failed",
            "Invalid password",
            actor_id=str(uid_val) if uid_val else None,
            tenant_id=str(uid_val) if uid_val else None,
            outcome="denied",
            source_ip=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not is_active:
        request.state._audit_logged = True
        audit_log(
            "auth_service",
            "login_deactivated",
            "Attempted login to deactivated account",
            actor_id=str(uid_val) if uid_val else None,
            tenant_id=str(uid_val) if uid_val else None,
            outcome="denied",
            source_ip=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": uname, "role": urole}, expires_delta=access_token_expires
    )
    audit_log(
        "auth_service",
        "login_success",
        "User authenticated",
        actor_id=str(uid_val) if uid_val else None,
        tenant_id=str(uid_val) if uid_val else None,
        resource_type="user",
        resource_id=str(uid_val) if uid_val else None,
        outcome="success",
        source_ip=client_ip,
        extra={"role": urole},
    )
    return {"access_token": access_token, "token_type": "bearer"}


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_session)):
    register_rate_limiter.check(request)
    if not form_data.username or not form_data.username.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Username cannot be empty",
        )
    normalized_username = form_data.username.strip()

    if not form_data.password or not form_data.password.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password cannot be empty",
        )
    if len(form_data.password) < 8:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password must be at least 8 characters long",
        )
    if len(form_data.password.encode("utf-8")) > 72:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password cannot exceed 72 bytes",
        )

    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        existing_uid = db.execute(
            text("SELECT app_security.resolve_user_id(:username)"),
            {"username": normalized_username},
        ).scalar()
        user_exists = existing_uid is not None
    else:
        user_exists = db.query(User).filter(User.username == normalized_username).first() is not None

    if user_exists:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered",
        )
    
    # Roles cannot be chosen or escalated through request payloads — all new users receive base role 'buyer'
    hashed_password = get_password_hash(form_data.password)
    new_user_id = uuid.uuid4()
    new_user = User(
        id=new_user_id,
        username=normalized_username,
        hashed_password=hashed_password,
        role="buyer",
    )
    set_session_tenant_user_id(db, new_user_id)
    db.add(new_user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered",
        )
    db.refresh(new_user)

    audit_log(
        "auth_service",
        "register_success",
        "New buyer account registered",
        actor_id=str(new_user.id),
        tenant_id=str(new_user.id),
        resource_type="user",
        resource_id=str(new_user.id),
        outcome="success",
        source_ip=extract_client_ip(request),
        extra={"role": new_user.role},
    )
    
    # Password hash is NEVER returned in response
    return {
        "message": "User registered successfully",
        "username": new_user.username,
        "role": new_user.role,
    }


@router.get("/me")
def get_me(current_user: User = Depends(get_current_user)):
    """Return verified caller identity and profile metadata. Password hashes are never disclosed."""
    return {
        "id": str(current_user.id),
        "username": current_user.username,
        "role": current_user.role,
        "is_active": current_user.is_active,
        "created_at": current_user.created_at.isoformat() if current_user.created_at else None,
        "updated_at": current_user.updated_at.isoformat() if current_user.updated_at else None,
    }


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_session),
):
    """Self-service password change for authenticated active callers."""
    # Verify current password
    if not payload.current_password or not verify_password(payload.current_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incorrect current password",
        )

    # Validate new password against established length and byte boundaries
    if not payload.new_password or not payload.new_password.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password cannot be empty",
        )
    if len(payload.new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password must be at least 8 characters long",
        )
    if len(payload.new_password.encode("utf-8")) > 72:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password cannot exceed 72 bytes",
        )

    # Hash new password without stripping whitespace
    new_hash = get_password_hash(payload.new_password)
    current_user.hashed_password = new_hash
    current_user.updated_at = datetime.now(timezone.utc)

    db.add(current_user)
    db.commit()
    db.refresh(current_user)

    return {"message": "Password changed successfully"}
