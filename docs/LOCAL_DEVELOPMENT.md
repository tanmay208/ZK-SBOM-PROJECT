# Local Development

## Prerequisites

- Python 3.11 is used by backend Dockerfiles.
- Node/npm compatible with the locked Next.js 16.3.5 application. The package manifest does not declare an exact Node version.
- PostgreSQL reachable with the schema migrated to the revision required by the code. Compose does not provide a database.
- For proof execution: profile-selected circuit artifacts and matching Nargo/Barretenberg tools.

## Environment

Copy variable names from the root [.env.local_dev.example](../.env.local_dev.example) into a local ignored `.env.local_dev` with freshly generated local secrets for Docker Compose (`docker compose --env-file .env.local_dev -f docker/docker-compose.local.yml up -d`). Never commit `.env*`, credential-bearing database URLs, signing secrets, or private keys.

The backend reads environment variables from `.env.local_dev` via `docker/docker-compose.local.yml`. Canonical local PostgreSQL (`zkp_sbom_local_dev`) listens on `127.0.0.1:5433` (`ZKP_SBOM_LOCAL_DEV`, Alembic rev **`030`**). Next.js reads frontend environment from `frontend/.env.local`; the API base URL defaults to `http://localhost:8000` (`NEXT_PUBLIC_API_URL`).

## Frontend

From frontend/:

    npm ci
    npm test
    npx tsc --noEmit
    npx eslint .
    npm run build
    npm run dev

The test script calls npx tsx; tsx is not currently a declared frontend dependency. A clean network-isolated install may not run that script reproducibly.

The root requirements.txt composes backend/shared runtime dependencies with python-dotenv for the Alembic environment. requirements-dev.txt adds the pinned pytest and httpx versions used by the backend tests.

## Backend tests

From the repository root:

    python -m pip install -r requirements-dev.txt
    python -m pytest -q

## Backend/container startup

For local API development, configure database, secrets, profile, and service variables, then from backend/ run a selected FastAPI entry point, for example:

    python -m uvicorn verification_service.app.main:app --host 127.0.0.1 --port 8000

App startup validates configuration and database initialization, so a working PostgreSQL connection and configured crypto profile are required. Proof operations also require the command-line toolchain and artifacts.

Compose starts an internal gateway and service containers but has no database or frontend service and no host ports mapping. Its default database host is a Compose service name and must be configured for the actual local database. The internal gateway is not reachable from a host browser by default. Production ingress/TLS is Stage23, not part of these steps.
