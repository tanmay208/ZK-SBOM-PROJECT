# Project Limitations and Roadmap

## Known Technical Gaps & Limits (Verified MP NEXT / MP NEXT+2)
| ID | Area | Verified Description |
|---|---|---|
| `CAP-GAP-01` | Intake cap vs V2 `d12` | Both CycloneDX and SPDX HTTP intake hard-reject `> 1,024` components via `shared/crypto/merkle.py:MAX_COMPONENTS`, blocking V2 `d12` (`1,025–4,096`) via HTTP. |
| `CAP-GAP-02` | JSON envelope expansion | Frontend UI caps raw `.json` at `8 MiB`, then JSON-stringifies it inside `application/json` to a `10 MiB` Nginx/ASGI cap; pretty-printed `~6.7–8.0 MiB` files can hit HTTP `413`. Direct `multipart/form-data` avoids escaping expansion. |
| `CAP-GAP-03` | UI feature scope | Upload page accepts CycloneDX only (`POST /api/v1/sbom/upload/spdx` is API-only). `/proofs/generate` omits `protocol_version`/`depth_class` (defaults to V1 `1.0`). |
| `CAP-GAP-04` | Timeout mismatch | Frontend `API_CONFIG.TIMEOUT_MS = 30000` (`30s`) vs Nginx `proxy_read_timeout 600`. |
| `CAP-GAP-05` | Production Compose drift | `docker/docker-compose.yml` omits V2 worker env vars and CRS mounts present in `docker/docker-compose.local.yml`. |
| `CAP-GAP-06` | Outbox V2 metadata | `backend/zkp_service/app/worker.py:234` calls `queue.enqueue(job.id, job.user_id, attempt=1)` without forwarding `protocol_version` or `depth_class`. |
| `CAP-GAP-07` | Redis memory cap | `maxmemory=0` (`noeviction`); bounded only by `512 MiB` container cgroup. |

## Scale & Proving Status
- **V1 (`1.0`, fixed `d10`):** Verified E2E up to **`837` real components** (`1.88 MiB`, `256/256` segments, certified).
- **V2 `d5` (`32` cap) & `d7` (`128` cap):** Verified E2E with `2` active components (sparse-padded lanes). Populated `128`-component V2 `d7` is **`NOT TESTED`**.
- **V2 `d10` (`1,024` cap):** **`BLOCKED`** (host RAM/time constraints; est. `~11.2h` @ `1` worker).
- **V2 `d12` (`4,096` cap):** **`NOT TESTED`** (intake also capped at `1,024`; est. `~44.8h` @ `1` worker).
- **Real multi-worker Barretenberg V2 proving (`V2_CHUNK_WORKERS > 1`):** **`NOT TESTED`**.
- **Full Production Readiness:** **NOT ESTABLISHED** (`MFAP-03/05/09/10/11` remain `CONDITIONAL`; `EX-01`–`EX-08` are governance-accepted residual risks from MP N).

## Historical Archive Notes
- **`master_archive/`** pruned from `301 MiB` (`138` files) across MP NEXT+1 and MP NEXT+2 down to `1` unique evidence file (`master_archive/historical_evidence/negative_tests_evidence.json`, `1,936` B).
- **`archive/proofs/temp/` (`RAT-005`, `261` files, `751,992` B, job `340235b8-71d6-4d6b-84de-284e72a7fb18`):** Retired from the current working tree in MP NEXT+2 (zero runtime/test/CI refs; full SHA-256 manifest archived in MP NEXT+2 external report 3; original `.zip` remains recoverable from Git history). Deleting current files does **not** remove blobs from old Git commits.
- **Git history size (`.git/` = `221.1 MiB`):** Dominated by the `6` tracked V2 ACIR JSONs (`258.6 MiB` uncompressed) and previously deleted historical `.bak` zips (`38.5 MiB`). No history rewrite authorized.
