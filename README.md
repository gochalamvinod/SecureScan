# SecureScan

**Defensive File Malware Screening Platform** built with Java 21, Spring Boot 4.2, PostgreSQL 16, Flyway, React 19, TypeScript, Tailwind CSS, and ClamAV.

SecureScan lets authenticated users submit files for defensive malware inspection and track scan history without exposing uploaded bytes. Every upload is streamed into private quarantine under an opaque UUID key, fingerprinted with SHA-256 on the fly, validated against allowlists, magic signatures, and archive limits, and scanned asynchronously by a bounded worker pool against a local ClamAV daemon.

---

## Problem & Solution

- **Problem:** Accepting untrusted user uploads synchronously on web threads or saving files with client-supplied names exposes applications to heap exhaustion, path traversal, extension/MIME spoofing, ZIP bombs, and hanging requests when scanning is slow or unavailable.
- **Solution:** SecureScan streams uploads (up to **100 MB** by default) directly to private quarantine (`0600` permissions where supported) with server-generated UUID storage keys, enforces defense-in-depth intake validation (terminating archives whose extracted contents exceed **500 MB** with `413` `"File size not supported"`), persists metadata and `QUEUED` jobs transactionally (with compensating file cleanup on DB failure), and scans asynchronously via ClamAV's `zINSTREAM` TCP protocol—mapping daemon failures strictly to `SCAN_ERROR` rather than clean.
- **Verified Quality & Coverage ([`docs/10-testing-plan.md`](docs/10-testing-plan.md)):** Across `26` backend unit/security/end-to-end tests (`./mvnw test`), `1` PostgreSQL 16 + Flyway Testcontainers test (`PostgresFlywayTestcontainersIT`), `11` frontend Vitest tests (`npm test`), and live end-to-end verification against PostgreSQL 16 + ClamAV `1.5.5` (including 35 MB scan, 101 MB rejection, >500 MB ZIP termination, SSE, and Scan History): **90.6% JaCoCo line coverage (`1586/1751`)**, **66.1% branch coverage (`407/616`)**, **0 ESLint/TypeScript errors**, and **0 high/critical `npm audit` vulnerabilities**.

---

## Tech Stack

- **Frontend:** React 19, TypeScript 5.7, Vite 7, Tailwind CSS 4, React Router 7, TanStack Query 5, Lucide Icons (`7` pages, `8` components)
- **Backend:** Java 21, Spring Boot 4.2.0 (`20` route handlers across `4` controllers), Spring Data JPA (`6` entities, `6` repositories), Spring Security 7 (BCrypt + HS256 JWT), Flyway (`3` migrations), Micrometer + Actuator
- **Database & Storage:** PostgreSQL 16 (`TIMESTAMPTZ`, `JSONB` GIN index, `CHECK` constraints) + private local quarantine volume (never web-accessible)
- **Scanner & Observability:** ClamAV (`clamd` TCP `zPING`/`zVERSION`/`zINSTREAM`, plus offline `mock` mode), Prometheus metrics, `X-Correlation-ID` MDC logging
- **Deployment & CI:** Docker multi-stage builds (non-root `eclipse-temurin:21-jre-alpine` & `nginx:1.27-alpine`), Docker Compose ([`infra/`](infra/)), GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))

---

## Intake Validation, Quarantine & Guardrails

| Component | Role | How It's Used |
|---|---|---|
| **LocalQuarantineFileStorageService** | Streaming private storage | [`LocalQuarantineFileStorageService.java`](backend/src/main/java/com/securityscan/file/LocalQuarantineFileStorageService.java) streams uploads to opaque UUID paths outside web root while computing SHA-256 and enforcing byte caps without buffering whole files in heap. |
| **FileIntakeValidator** | Defense-in-depth filtering | [`FileIntakeValidator.java`](backend/src/main/java/com/securityscan/file/FileIntakeValidator.java) strips traversal paths, rejects empty/disallowed/double extensions (`invoice.pdf.exe`), checks MIME and magic bytes (`MZ`, `ELF`, Mach-O, `#!`, PDF, PNG, JPEG, GIF, WEBP, GZIP, ZIP), and immediately terminates Zip Slip, encrypted ZIPs, >100x expansion bombs, or archives exceeding **500 MB** uncompressed (`413` `"File size not supported"`). |
| **ScanOrchestrator & Worker** | Transactional async dispatch | [`ScanOrchestrator.java`](backend/src/main/java/com/securityscan/scan/ScanOrchestrator.java) runs compensating file cleanup if DB persistence fails and dispatches `afterCommit`; [`ScanWorkerService.java`](backend/src/main/java/com/securityscan/scan/ScanWorkerService.java) claims jobs atomically with bounded concurrency and retry backoff. |
| **ClamAvEngine** | Antivirus socket adapter | [`ClamAvEngine.java`](backend/src/main/java/com/securityscan/engine/ClamAvEngine.java) enforces connect/scan timeouts, bounded semaphores, signature freshness checks, and strict status mapping (`OK` → `CLEAN_BY_ENGINE`, `FOUND` → `THREAT_DETECTED`, errors/timeouts → `SCAN_ERROR`). |
| **RetentionService** | Automated lifecycle purge | [`RetentionService.java`](backend/src/main/java/com/securityscan/retention/RetentionService.java) removes expired quarantine bytes and file/scan metadata on schedule (or manual admin trigger) while preserving `audit_event` records. |

**Key Security Controls & Scope Boundaries:**
- **Auth, CSRF & Isolation:** HS256 JWT issued in `HttpOnly` `SameSite=Lax` cookies (plus `Authorization: Bearer` support), `X-XSRF-TOKEN` enforcement for cookie-authenticated mutations, per-IP/user rate limiting ([`RateLimitingFilter.java`](backend/src/main/java/com/securityscan/security/RateLimitingFilter.java)), active per-user scan quotas, strict owner authorization on all file/scan queries, and React auto-escaped filenames with zero inline file previews.
- **Scope Limitations:** `CLEAN_BY_ENGINE` means ClamAV detected no known malware signature—never a guarantee that a file is harmless. Executing/detonating samples, public anonymous hosting, and automatic external file sharing are explicitly out of scope.

---

## Architecture

```mermaid
flowchart LR
  subgraph Intake["Upload & Quarantine"]
    U["React SPA / API Client"] -->|"HTTPS · Cookie/JWT + CSRF"| A["Spring Boot API<br/>(Rate Limit · Auth · Intake Validation)"]
    A -->|"Stream + SHA-256 (UUID key)"| Q[("Private Quarantine Volume<br/>(0600 · non-web-root)")]
    A -->|"Transaction + Compensating Cleanup"| P[("PostgreSQL 16<br/>(6 tables · Flyway)")]
  end
  subgraph Processing["Async Scan & Reporting"]
    A -.->|"afterCommit dispatch"| W["Bounded Scan Worker<br/>(Idempotent Claim + Retries)"]
    W -->|"zINSTREAM (private scanner_net)"| C["ClamAV Daemon<br/>(:3310)"]
    C -->|"OK / FOUND / ERROR"| W
    W -->|"ScanResult + AuditEvent"| P
    U -->|"Poll / SSE / JSON Report"| A
  end
```

---

## Getting Started

**Prerequisites:** Java 21, Node.js `>=20`, and Docker Desktop / Docker Engine.

```bash
cp .env.example .env   # Set DB_PASSWORD, JWT_SECRET, and optional BOOTSTRAP_ADMIN_PASSWORD
```

### Option 1: Full Docker Compose Stack

```bash
docker compose --env-file .env -f infra/docker-compose.yml up --build -d
docker compose -f infra/docker-compose.yml logs -f clamav   # Wait for initial signature load
```

Open **http://localhost:3000**.

### Option 2: Local Development (Postgres + ClamAV in Docker, Apps on Host)

```bash
docker compose -f infra/docker-compose.dev.yml up -d
```

Run in separate terminals:

```powershell
# Terminal 1 — Backend on :8080 (add $env:SCANNER_MODE="mock" for offline testing without ClamAV)
cd backend
.\mvnw.cmd spring-boot:run

# Terminal 2 — Frontend on :5173
cd frontend
npm install
npm run dev
```

Key `.env` options (see [`.env.example`](.env.example)): `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `SCANNER_MODE`, `CLAMAV_HOST`, `CLAMAV_PORT`, `QUARANTINE_DIR`, `MAX_FILE_SIZE_BYTES` (default `104857600` / 100 MB), `ARCHIVE_MAX_UNCOMPRESSED_BYTES` (default `524288000` / 500 MB), `JWT_SECRET`, `REQUIRE_STRONG_JWT_SECRET`, `CORS_ALLOWED_ORIGINS`, `BOOTSTRAP_ADMIN_ENABLED`.

---

## API & Testing

All routes except `/actuator/health`, `/actuator/info`, and `/api/v1/auth/{register,login,logout,csrf}` require authentication via `HttpOnly` session cookie (with `X-XSRF-TOKEN`) or `Authorization: Bearer <token>`. The SPA provides `/`, `/upload`, `/scans`, `/scans/:scanId`, `/admin`, `/login`, and `/register`. Full schema details are in [`docs/openapi.yaml`](docs/openapi.yaml).

| Area | Endpoints |
|---|---|
| **Auth & Policy** | `POST /api/v1/auth/{register,login,logout}`, `GET /api/v1/auth/{me,csrf}` |
| **Files & Intake** | `POST /api/v1/files` (`202 Accepted`), `GET /api/v1/files/{fileId}`, `DELETE /api/v1/files/{fileId}` |
| **Scans & Reports** | `GET /api/v1/scans`, `GET /api/v1/scans/summary`, `GET /api/v1/scans/{scanId}`, `GET /api/v1/scans/{scanId}/{report,events}` |
| **Admin Operations** | `GET /api/v1/admin/health`, `GET /api/v1/admin/scans/failed`, `POST /api/v1/admin/scans/{scanId}/retry`, `GET/PUT /api/v1/admin/settings`, `POST /api/v1/admin/retention/run`, `GET /api/v1/admin/audit-events` |

```powershell
cd frontend
npm run lint                                               # ESLint (0 errors / 0 warnings)
npm run typecheck                                          # TypeScript strict check
npm test                                                   # Vitest component & page suite (11 tests)
npm run build                                              # Vite production bundle

cd ..\backend
.\mvnw.cmd test                                            # Unit + MockMvc E2E + security tests (26 tests)
.\mvnw.cmd test -Dtest=PostgresFlywayTestcontainersIT      # PostgreSQL 16 + Flyway validation (requires Docker)
.\mvnw.cmd verify                                          # Full tests, JaCoCo report, and bootable JAR
```

---

## Deployment & Roadmap

- **Docker & Nginx:** [`infra/docker-compose.yml`](infra/docker-compose.yml) isolates PostgreSQL (`db_net`) and ClamAV (`scanner_net`, configured with `StreamMaxLength 105M`, `MaxFileSize 110M`, `MaxScanSize 550M`) on internal networks with no public ports, runs [`backend/Dockerfile`](backend/Dockerfile) and [`frontend/Dockerfile`](frontend/Dockerfile) as non-root users, and applies CSP, `X-Frame-Options: DENY`, and `105m` upload limits in [`frontend/nginx.conf`](frontend/nginx.conf).
- **Roadmap ([`docs/12-roadmap.md`](docs/12-roadmap.md)):** RabbitMQ durable job queue, separate containerized scanner workers, private S3-compatible object storage, optional hash-reputation lookup, and CSV/analytics exports.
