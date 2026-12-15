# Tech Stack & Local Environment

## Pinned Toolchain & Runtime Versions (Verified)
- **Zero-Knowledge Toolchain (Pinned):** Noir `0.32.0` (`noirc 0.32.0+c679f01a19b02ad2ac2287c8e699b46887f7872c`), Barretenberg `0.46.1` (`bb 0.46.1`) — installed inside `mainproject-zkp-service-1` & `mainproject-zkp-worker-1`.
- **Backend:** Python `3.12.10` (`.venv/` on Windows host) / `3.11-slim` (Docker services), FastAPI, SQLAlchemy 2, Alembic (`026` deployed), `psycopg2`, `redis`.
- **Database & Cache:** PostgreSQL `16.15` (`postgres:16-alpine`, `zkp_sbom_local_dev`, host `127.0.0.1:5433`, DB `ZKP_SBOM_LOCAL_DEV`); Redis `7-alpine` (`zkp_sbom_local_redis`, host `127.0.0.1:6379`).
- **Frontend:** Next.js `16.x`, React `19`, TypeScript `^5`, Node `@types/node ^20`.
- **Compose & Env Files:** `docker-compose.local.yml` paired strictly with `.env.local_dev` (never print or commit secrets; template `.env.local_dev.example`; root `.env` is reserved & untouched).

## Docker Build & CLI Notes
- Run tests from `E:\Main Project` using `& 'E:\Main Project\.venv\Scripts\python.exe' -m pytest ...` with `$env:PYTHONPATH = 'E:\Main Project\backend'`.
- For detailed environment notes, see [DEVELOPMENT_AND_ENVIRONMENT.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/DEVELOPMENT_AND_ENVIRONMENT.md).
