# 3. Project Structure

Suggested repository layout:

```text
securescan/
├── backend/
│   ├── pom.xml
│   └── src/
│       ├── main/java/com/example/securescan/
│       │   ├── SecureScanApplication.java
│       │   ├── config/
│       │   ├── security/
│       │   ├── auth/
│       │   ├── user/
│       │   ├── file/
│       │   ├── scan/
│       │   ├── engine/
│       │   ├── report/
│       │   ├── common/
│       │   └── retention/
│       └── main/resources/
│           ├── application.yml
│           └── db/migration/
├── frontend/
│   ├── package.json
│   └── src/
│       ├── api/
│       ├── components/
│       ├── pages/
│       ├── hooks/
│       ├── types/
│       └── App.jsx
├── infra/
│   └── docker-compose.yml
├── docs/
└── README.md
```

## Backend package responsibilities
- `auth`: login, registration, token issuance.
- `security`: Spring Security filter chain, authorization rules.
- `file`: upload controller, validation, storage abstraction, metadata entity.
- `scan`: scan-job entity, orchestration, worker, status transitions.
- `engine`: interface plus ClamAV adapter.
- `report`: result DTOs and report endpoints.
- `retention`: scheduled cleanup.
- `common`: error responses, exception handlers, correlation IDs.

## Core abstractions
- `FileStorageService`: stores, opens for scanning, and deletes private files.
- `AntivirusEngine`: engine-neutral scan contract.
- `ScanJobService`: creates and claims scan jobs.
- `ScanOrchestrator`: coordinates storage, job creation, and result persistence.
- `ScanResultRepository`: persists normalized findings.
