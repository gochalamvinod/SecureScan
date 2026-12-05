# 9. Security Checklist

## Upload boundary
- [ ] Authentication and per-user quotas.
- [ ] Maximum request and file size at reverse proxy and application.
- [ ] Allowlist formats required by the product; reject everything else.
- [ ] Validate extension, MIME hint, and file signature where practical; none alone is sufficient.
- [ ] Generate storage names; do not use user filename as path.
- [ ] Store outside web root in private quarantine.
- [ ] Stream to disk; do not load arbitrarily large files into memory.
- [ ] Protect against path traversal and archive bombs.
- [ ] Consider archive recursion, decompressed-size, and file-count limits.
- [ ] Reject encrypted archives if the scanner cannot inspect their contents, or report them as not fully inspected.

## Scanner boundary
- [ ] Run scanner as non-root with minimal filesystem permissions.
- [ ] Keep clamd private; no public port.
- [ ] Set connection and scan timeouts.
- [ ] Bound scan concurrency and queue depth.
- [ ] Keep signatures updated and monitor update freshness.
- [ ] Scanner unavailable means `SCAN_ERROR`, never clean.
- [ ] Isolate worker from production secrets and unrelated host paths.

## Application
- [ ] Enforce ownership on every file/scan query.
- [ ] Apply rate limits and quotas.
- [ ] Use secure password hashing (Argon2id or BCrypt via Spring Security).
- [ ] Use TLS in production.
- [ ] Keep secrets outside source control.
- [ ] Avoid logging contents, credentials, or sensitive file metadata.
- [ ] Audit administrative actions.
- [ ] Patch dependencies and container images.
- [ ] Define retention and deletion workflows.
- [ ] Back up database metadata securely.

## Privacy
- [ ] Explain what is stored and for how long.
- [ ] Obtain explicit consent before external file submission.
- [ ] Prefer hash reputation lookup over uploading bytes to a third party.
- [ ] Do not send confidential files to public scanning services without authorization.

## User-facing language
Use "No known threat detected by ClamAV" rather than "100% safe" or "virus-free".
