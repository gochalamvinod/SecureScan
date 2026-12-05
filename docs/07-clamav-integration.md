# 7. ClamAV Integration

## Role of ClamAV
ClamAV is a local antivirus engine that scans files against its signature database. It is one layer of defense, not a guarantee that a file is harmless.

## Recommended local setup
Run ClamAV in a separate container/service. The application should connect to the daemon over a private Docker network. Do not expose the daemon port to the public internet.

See `starter/docker-compose.yml`.

## Integration options
- Use a maintained Java ClamAV client library after reviewing its current maintenance, protocol compatibility, and security posture.
- Or implement the documented clamd protocol carefully, with strict timeouts, response parsing, and bounded connections.
- Keep the engine behind the `AntivirusEngine` interface so it can be replaced or tested with a fake implementation.

## Required behavior
- Connect timeout and scan timeout.
- Bounded concurrency and connection pool.
- Explicit result mapping: FOUND => `THREAT_DETECTED`; OK => `CLEAN_BY_ENGINE`; timeout/daemon error => `SCAN_ERROR`.
- Capture engine and signature database versions.
- Never map scanner failure to clean.
- Retry only transient failures, with a maximum attempt count and backoff.
- Do not return a file to the user just because scanning timed out.

## Safe test strategy
Use the official EICAR antivirus test file only in a controlled local test environment to verify antivirus integration. Do not use real malware samples. Check ClamAV's official documentation for the current test procedure and supported protocol.

## Signature updates
Keep signature updates enabled and monitor update health. A stale signature database should be visible as degraded scanner health, not hidden from users.
