import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, String, Uuid, text, true

from shared.database import Base


PRIMARY_ROLES = ("vendor", "buyer", "admin")
LEGACY_ROLES = ("auditor", "trusted_importer")
ALL_SUPPORTED_ROLES = PRIMARY_ROLES


def _utc_now_naive() -> datetime:
    """Return current UTC timestamp matching the naive DateTime column contract."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    username = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(50), nullable=False, default="buyer")  # primary roles: vendor, buyer, admin
    is_active = Column(Boolean, nullable=False, default=True, server_default=true())
    created_at = Column(DateTime, default=_utc_now_naive)
    updated_at = Column(
        DateTime,
        nullable=False,
        default=_utc_now_naive,
        onupdate=_utc_now_naive,
        server_default=text("CURRENT_TIMESTAMP"),
    )
