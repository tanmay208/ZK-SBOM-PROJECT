"""
Database initialisation script (PostgreSQL).

Usage:
  python -m scripts.init_db

Creates the configured PostgreSQL database (if it does not exist), the five
logical PostgreSQL schemas, and runs Alembic migrations to bring the schema to head.

Requires DB_HOST, DB_USER, DB_PASSWORD, DB_NAME environment variables.
"""

import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL

from shared.config import ConfigurationError, get_db_settings
from shared.database import ensure_schemas

_SAFE_DB_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


def _validate_database_name(name: str) -> str:
    """Validate PostgreSQL database identifier fail-closed before DDL quoting."""
    cleaned = (name or "").strip()
    if not _SAFE_DB_NAME_RE.match(cleaned):
        raise ConfigurationError(
            "Invalid DB_NAME identifier; must match ^[A-Za-z_][A-Za-z0-9_]{0,62}$"
        )
    return cleaned


def create_database_if_not_exists() -> None:
    """Connect to 'postgres' maintenance DB and create DB_NAME if absent."""
    settings = get_db_settings()
    db_name = _validate_database_name(settings.name)
    settings.validate_tls()
    query: dict[str, str] = {"sslmode": settings.normalized_ssl_mode}
    if settings.ssl_root_cert and settings.ssl_root_cert.strip():
        query["sslrootcert"] = settings.ssl_root_cert.strip()

    admin_url = URL.create(
        drivername="postgresql+psycopg2",
        username=settings.user,
        password=settings.password,
        host=settings.host,
        port=settings.port,
        database="postgres",
        query=query,
    )
    engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :db_name"),
                {"db_name": db_name},
            ).scalar()
            if exists is None:
                print(f"Creating database '{db_name}'...")
                quoted_name = engine.dialect.identifier_preparer.quote(db_name)
                conn.execute(text(f"CREATE DATABASE {quoted_name}"))
                print(f"Database '{db_name}' created.")
            else:
                print(f"Database '{db_name}' already exists.")
    finally:
        engine.dispose()


def run_alembic_upgrade() -> None:
    """Run alembic upgrade head."""
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=backend_dir,
        capture_output=True,
        text=True,
    )
    print(result.stdout)
    if result.returncode != 0:
        print(f"Alembic error:\n{result.stderr}", file=sys.stderr)
        sys.exit(1)
    print("Alembic upgrade complete.")


def main() -> None:
    print("=== ZKP-SBOM Database Initialisation ===")
    print()

    # Step 1: Create database
    try:
        create_database_if_not_exists()
    except Exception as e:
        print(f"Could not connect to PostgreSQL ({type(e).__name__}).")
        print("Ensure PostgreSQL is running and DB_* env vars are set.")
        sys.exit(1)

    # Step 2: Create schemas
    settings = get_db_settings()
    from shared.database import init_engine
    engine = init_engine(settings)
    ensure_schemas(engine)
    print("Logical schemas verified.")

    # Step 3: Run migrations
    run_alembic_upgrade()
    print()
    print("=== Initialisation complete ===")


if __name__ == "__main__":
    main()
