# 2. Architecture

## High-level components

```text
React SPA
   |
   | HTTPS / JWT
   v
Spring Boot API
   |-- Auth & authorization
   |-- Upload validation
   |-- File metadata service
   |-- Scan-job service
   |-- Report/query service
   |
   +---- PostgreSQL (users, metadata, jobs, results)
   |
   +---- Private quarantine volume (opaque UUID filenames)
   |
   +---- Worker / queue
             |
             v
        ClamAV daemon
```

For the MVP, the API and worker can live in one Spring Boot deployment with a bounded executor. A later version can use RabbitMQ or Redis Streams and a separate worker deployment.

## Trust boundaries
- Browser input is untrusted.
- Uploaded bytes are untrusted, even when the extension and MIME type look valid.
- The API process should not execute or preview files.
- The scanner is a separate service with restricted permissions.
- The database stores metadata, not file contents.
- Quarantine storage must not be web-accessible.

## Scan lifecycle
1. Client requests upload.
2. API authenticates and checks quota.
3. API streams bytes to a generated private path while enforcing the byte limit.
4. API computes SHA-256 during the write.
5. API inserts file and scan-job rows in a transaction.
6. Worker claims the job and changes state to `SCANNING`.
7. Worker asks ClamAV to scan the private file with a timeout.
8. Worker persists the engine result, engine/signature metadata, and completion time.
9. Client polls `GET /api/v1/scans/{scanId}` or receives an optional server-sent event.
10. Retention worker deletes expired bytes and updates metadata.

## Design choices
- Use opaque UUID storage names. Never construct a path from a user-provided filename.
- Keep the original filename only as escaped display metadata.
- Use streaming I/O to avoid loading large uploads entirely into heap memory.
- Use a database transaction for metadata/job creation, and compensating cleanup if file storage succeeds but DB persistence fails.
- Use a bounded worker pool. Never create an unbounded thread per upload.
- Make job processing idempotent so retries do not create duplicate results.

## Suggested future evolution
- RabbitMQ for durable job delivery.
- Separate scanner workers in isolated containers.
- Object storage with private bucket policies.
- SSE for live progress.
- Multi-engine orchestration after privacy, cost, and licensing review.
