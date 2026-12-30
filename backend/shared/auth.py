import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import text
from sqlalchemy.orm import Session

from shared.database import get_session, set_session_tenant_user_id
from shared.config import ConfigurationError
from shared.models.user import User
from shared.security import api_authenticated_rate_limiter

_STRICTER_RATE_LIMIT_PREFIXES = (
    "/api/v1/auth/login",
    "/api/v1/auth/register",
    "/api/v1/zkp/generate",
    "/api/v1/sbom/upload",
    "/api/v1/admin",
)

ALGORITHM = "HS256"
# Single source of truth for access token lifetime (bounded 1..1440 minutes).
try:
    _raw_expire = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", str(60 * 24)))
    ACCESS_TOKEN_EXPIRE_MINUTES = max(1, min(_raw_expire, 60 * 24))
except ValueError:
    ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24

JWT_ISSUER = os.environ.get("JWT_ISSUER", "zk-sbom-verify").strip() or "zk-sbom-verify"
JWT_AUDIENCE = os.environ.get("JWT_AUDIENCE", "zk-sbom-api").strip() or "zk-sbom-api"
JWT_KEY_ID = os.environ.get("JWT_KEY_ID", "primary-hs256").strip() or "primary-hs256"

# Precomputed dummy hash for constant-time comparison when a user does not exist
DUMMY_PASSWORD_HASH = "$2b$12$/9NZ3/0UUvl/Q2HI5pMq1.13pOxkyJ4zVnrkkkrypcyqIYIeg3j7G"

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def get_jwt_secret() -> str:
    """Retrieve the active JWT signing secret from environment configuration.

    Production services must fail closed when the signing secret is absent.
    """
    secret = os.environ.get("JWT_SECRET_KEY")
    if not secret:
        raise ConfigurationError("JWT_SECRET_KEY is not set")
    return secret


def get_jwt_verification_keys() -> dict[str, str]:
    """Return explicit map of trusted kid -> secret for JWT verification.

    Always includes the active ``JWT_KEY_ID`` mapped to ``JWT_SECRET_KEY``.
    Optionally loads additional rollover verification keys from JSON env var
    ``JWT_VERIFICATION_KEYS`` (e.g. ``{"prev-kid": "<secret>"}``). Fails closed
    on malformed configuration without exposing secret values.
    """
    keys: dict[str, str] = {JWT_KEY_ID: get_jwt_secret()}
    raw_extra = os.environ.get("JWT_VERIFICATION_KEYS", "").strip()
    if raw_extra:
        try:
            parsed = json.loads(raw_extra)
        except json.JSONDecodeError as exc:
            raise ConfigurationError("JWT_VERIFICATION_KEYS must be valid JSON") from exc
        if not isinstance(parsed, dict):
            raise ConfigurationError("JWT_VERIFICATION_KEYS must be a JSON object mapping kid to secret")
        for kid, secret in parsed.items():
            if not isinstance(kid, str) or not kid.strip() or not isinstance(secret, str) or not secret.strip():
                raise ConfigurationError("JWT_VERIFICATION_KEYS entries must have non-empty string kid and secret")
            if kid.strip() != JWT_KEY_ID:
                keys[kid.strip()] = secret
    return keys


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        pw_bytes = plain_password.encode("utf-8")[:72]
        hash_bytes = hashed_password.encode("utf-8")
        return bcrypt.checkpw(pw_bytes, hash_bytes)
    except Exception:
        return False


def verify_dummy_password(plain_password: str) -> None:
    """Mitigate username enumeration timing attacks by running bcrypt on non-existent users."""
    try:
        pw_bytes = plain_password.encode("utf-8")[:72]
        bcrypt.checkpw(pw_bytes, DUMMY_PASSWORD_HASH.encode("utf-8"))
    except Exception:
        pass


def get_password_hash(password: str) -> str:
    pw_bytes = password.encode("utf-8")[:72]
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(pw_bytes, salt).decode("utf-8")


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta is not None:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.setdefault("iss", JWT_ISSUER)
    to_encode.setdefault("aud", JWT_AUDIENCE)
    to_encode.setdefault("jti", uuid.uuid4().hex)
    to_encode.update({"exp": expire, "iat": now.timestamp()})
    encoded_jwt = jwt.encode(
        to_encode,
        get_jwt_secret(),
        algorithm=ALGORITHM,
        headers={"kid": JWT_KEY_ID},
    )
    return encoded_jwt


def is_strict_jwt_enabled() -> bool:
    """Return True when strict JWT claim validation (iss/aud/jti/kid) is enabled."""
    return os.environ.get("JWT_REQUIRE_STRICT_CLAIMS", "false").strip().lower() == "true"


def get_current_user(
    request: Request = None,
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_session),
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    strict_claims = is_strict_jwt_enabled()
    try:
        unverified_header = jwt.get_unverified_header(token)
        tok_kid = unverified_header.get("kid")
        verification_keys = get_jwt_verification_keys()
        if strict_claims:
            if not isinstance(tok_kid, str) or not tok_kid.strip():
                raise credentials_exception
            tok_kid_clean = tok_kid.strip()
            if tok_kid_clean not in verification_keys:
                raise credentials_exception
            verify_secret = verification_keys[tok_kid_clean]
        elif isinstance(tok_kid, str) and tok_kid.strip():
            tok_kid_clean = tok_kid.strip()
            if tok_kid_clean not in verification_keys:
                raise credentials_exception
            verify_secret = verification_keys[tok_kid_clean]
        else:
            verify_secret = get_jwt_secret()
        unverified_claims = jwt.decode(
            token,
            options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
        )
        has_aud = "aud" in unverified_claims
        has_iss = "iss" in unverified_claims
        tok_jti = unverified_claims.get("jti")
        if strict_claims and (
            not has_aud
            or not has_iss
            or not isinstance(tok_jti, str)
            or not tok_jti.strip()
        ):
            raise credentials_exception

        decode_kwargs: dict = {
            "algorithms": [ALGORITHM],
            "options": {"require": ["exp", "sub"]},
        }
        if has_aud or strict_claims:
            decode_kwargs["audience"] = JWT_AUDIENCE
        else:
            decode_kwargs["options"]["verify_aud"] = False
        if has_iss or strict_claims:
            decode_kwargs["issuer"] = JWT_ISSUER

        payload = jwt.decode(token, verify_secret, **decode_kwargs)
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception
        
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        resolved_uid = db.execute(
            text("SELECT app_security.resolve_user_id(:username)"),
            {"username": username},
        ).scalar()
        if resolved_uid is None:
            raise credentials_exception
        set_session_tenant_user_id(db, resolved_uid)
        user = db.query(User).filter(User.id == resolved_uid).first()
    else:
        user = db.query(User).filter(User.username == username).first()
        if user is not None:
            set_session_tenant_user_id(db, user.id)

    if user is None:
        raise credentials_exception
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    # Reject malformed nbf claim types if present (PyJWT enforces nbf value when valid)
    if "nbf" in payload:
        nbf_val = payload.get("nbf")
        if isinstance(nbf_val, bool) or not isinstance(nbf_val, (int, float)):
            raise credentials_exception

    # Invalidate tokens issued prior to the user's latest credential update (e.g. password change)
    iat = payload.get("iat")
    if iat is None or isinstance(iat, bool) or not isinstance(iat, (int, float)):
        raise credentials_exception

    try:
        token_issued_at = datetime.fromtimestamp(float(iat), tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        raise credentials_exception

    # Reject tokens with issued-at claims in the future beyond acceptable clock skew (60s)
    now_utc = datetime.now(timezone.utc)
    if token_issued_at > now_utc + timedelta(seconds=60):
        raise credentials_exception

    if user.updated_at is not None:
        user_updated_at = user.updated_at if user.updated_at.tzinfo else user.updated_at.replace(tzinfo=timezone.utc)
        if (user_updated_at.timestamp() - token_issued_at.timestamp()) > 0.05:
            raise credentials_exception

    if request is not None:
        req_path = request.url.path if getattr(request, "url", None) else ""
        if not any(req_path.startswith(prefix) for prefix in _STRICTER_RATE_LIMIT_PREFIXES):
            api_authenticated_rate_limiter.check(request, user_id=str(user.id))

    return user


def require_roles(*allowed_roles: str) -> Callable:
    """Build a dependency that enforces server-side role authorization."""
    if not allowed_roles:
        raise ValueError("At least one role is required")

    def role_dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return current_user

    return role_dependency
