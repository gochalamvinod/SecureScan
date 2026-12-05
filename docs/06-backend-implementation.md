# 6. Spring Boot Backend Implementation

## Suggested dependencies
Use Spring Initializr with:
- Spring Web
- Spring Data JPA
- Spring Security
- Validation
- PostgreSQL Driver
- Flyway Migration
- Actuator
- Lombok (optional)
- Spring Boot Test
- Testcontainers (test scope)

Use a currently supported Spring Boot release and Java 21. Keep dependency versions managed by the Spring Boot parent/BOM.

## Build order

### Step 1 — Bootstrap
Create the application, configure PostgreSQL, add Flyway, and verify `/actuator/health`.

### Step 2 — Domain model
Create `ScannedFile`, `ScanJob`, `ScanResult`, and repositories. Use UUID IDs and explicit enums for statuses.

### Step 3 — Storage abstraction
Create `FileStorageService` with methods such as:
- `StoredFile store(InputStream input, long maxBytes)`
- `InputStream open(String storageKey)`
- `void delete(String storageKey)`

Implementation requirements:
- Generate storage key on server.
- Normalize and validate paths.
- Store outside static/public directories.
- Create files with restrictive permissions where supported.
- Stream input and enforce byte limit while copying.
- Delete partial files if any operation fails.

### Step 4 — Upload endpoint
Use `MultipartFile` only as a transport abstraction; avoid `getBytes()` for large files. Validate empty file, size, extension allowlist, and detected content type. Extension and MIME checks are only filters, not proof of file safety.

### Step 5 — Hashing
Calculate SHA-256 while streaming to disk. Use `MessageDigest` and `HexFormat`. Do not trust a client-supplied hash.

### Step 6 — Scan orchestration
Persist metadata and a queued job. Dispatch to a bounded worker. Ensure the worker claims a job once and persists terminal status even when the engine errors.

### Step 7 — API security
Add authentication, ownership checks, rate limits, CSRF strategy appropriate to token/cookie design, and safe CORS configuration.

### Step 8 — Reporting
Return DTOs, not JPA entities. Escape user-controlled filename text in the UI. Include engine and signature versions when available.

## Example engine contract

```java
public interface AntivirusEngine {
    ScanEngineResult scan(Path quarantinedFile);
}

public record ScanEngineResult(
    String engineName,
    String engineVersion,
    String signatureVersion,
    boolean threatDetected,
    String threatName,
    long durationMs
) {}
```

## Example status enum

```java
public enum ScanStatus {
    QUEUED,
    SCANNING,
    CLEAN_BY_ENGINE,
    THREAT_DETECTED,
    SCAN_ERROR,
    REJECTED
}
```

## Error handling
Create a `@RestControllerAdvice` that maps validation, not-found, forbidden, too-large, scanner-timeout, and unexpected exceptions to stable error codes. Do not expose stack traces or internal filesystem paths.

## Transactions and filesystem
A database transaction cannot roll back a filesystem write. Use compensating cleanup:
1. Store file.
2. Persist metadata and job.
3. If persistence fails, delete the stored file.
For robust production workflows, use an outbox pattern or durable queue to avoid a DB-commit/queue-publish race.
