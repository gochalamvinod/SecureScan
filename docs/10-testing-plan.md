# 10. Testing Plan

## Unit tests
- SHA-256 output is deterministic.
- Empty and oversized files are rejected.
- Filename path traversal strings never affect storage location.
- Status transitions reject invalid transitions.
- Engine responses map to the correct statuses.
- Scanner exceptions and timeouts become `SCAN_ERROR`.
- Users cannot access another user's scans.

## Integration tests
- PostgreSQL repositories using Testcontainers.
- Upload -> queued job -> fake engine -> persisted result.
- Upload persistence failure triggers file cleanup.
- Retry limit and idempotency.
- ClamAV adapter against a local test daemon.
- Retention deletes expired bytes and metadata according to policy.

## Security tests
- Oversized request.
- Empty file.
- Double extension and mismatched MIME.
- Path traversal filename.
- ZIP with excessive entry count or expansion ratio.
- Unauthenticated and cross-user access.
- Scanner unavailable.
- Queue saturation.
- Malformed multipart request.

## Safe antivirus integration check
Use the EICAR test string/file as a standard antivirus test artifact in a controlled test environment. Never use live malware samples. Verify the scanner reports a detection and that the app maps it to `THREAT_DETECTED`.

## Acceptance criteria
- Upload returns a scan ID without waiting for the scan to finish.
- A successful scan is visible in history.
- Threat detection is clearly distinguished from scan failure.
- No upload is publicly accessible.
- No user can read another user's file or report.
- All scanner failures are visible and auditable.
