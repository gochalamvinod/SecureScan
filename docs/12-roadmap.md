# 12. Implementation Roadmap

Build in this order. Keep each phase runnable and tested.

## Phase 0 — Foundation
- Create Git repository and Spring Boot project.
- Add PostgreSQL, Flyway, Actuator.
- Add React app and basic routing.
- Add Docker Compose for local dependencies.

Deliverable: backend and frontend start locally.

## Phase 1 — File intake
- Implement file upload endpoint.
- Enforce size limits and allowlist.
- Add private storage abstraction.
- Generate UUID storage key and SHA-256.
- Persist file metadata.

Deliverable: safe file intake with no scanning yet.

## Phase 2 — Scan workflow
- Add scan job and status enum.
- Implement bounded worker.
- Add `AntivirusEngine` interface and fake engine for tests.
- Persist scan result and errors.

Deliverable: end-to-end flow with fake scanner.

## Phase 3 — ClamAV
- Run ClamAV locally.
- Implement adapter and timeouts.
- Capture engine/signature version.
- Verify using EICAR test artifact.

Deliverable: real local antivirus integration.

## Phase 4 — User experience
- Login/register and ownership checks.
- Upload progress and scan status polling.
- Dashboard, history, details.
- Error and limitation messaging.

Deliverable: usable MVP.

## Phase 5 — Production hardening
- Rate limits, quotas, retention.
- Archive limits and decompression protections.
- Audit logging and metrics.
- Integration/security tests.
- Container hardening.

Deliverable: portfolio-grade deployment candidate.

## Phase 6 — Advanced
- RabbitMQ durable queue.
- Separate scanner workers.
- SSE notifications.
- Optional hash reputation lookup.
- Multi-engine adapters.
- Admin analytics and CSV reports.

## Suggested 4-week schedule
- Week 1: foundation, schema, upload and storage.
- Week 2: jobs, fake engine, ClamAV integration.
- Week 3: auth, React dashboard, history and reports.
- Week 4: security hardening, tests, Docker deployment, README/demo.
