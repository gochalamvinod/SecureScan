# 4. Database Design

Use PostgreSQL. Store file bytes in private storage, not in database BLOB columns for the MVP.

## Main tables

### app_user
- `id UUID PRIMARY KEY`
- `email VARCHAR(255) UNIQUE NOT NULL`
- `password_hash VARCHAR(255) NOT NULL`
- `role VARCHAR(30) NOT NULL`
- `created_at TIMESTAMPTZ NOT NULL`

### scanned_file
- `id UUID PRIMARY KEY`
- `owner_id UUID REFERENCES app_user(id)`
- `original_name VARCHAR(255) NOT NULL`
- `storage_key VARCHAR(100) UNIQUE NOT NULL`
- `size_bytes BIGINT NOT NULL`
- `sha256 CHAR(64) NOT NULL`
- `detected_content_type VARCHAR(150)`
- `created_at TIMESTAMPTZ NOT NULL`
- `expires_at TIMESTAMPTZ`

### scan_job
- `id UUID PRIMARY KEY`
- `file_id UUID REFERENCES scanned_file(id)`
- `status VARCHAR(30) NOT NULL`
- `attempt_count INT NOT NULL DEFAULT 0`
- `created_at TIMESTAMPTZ NOT NULL`
- `started_at TIMESTAMPTZ`
- `completed_at TIMESTAMPTZ`
- `error_code VARCHAR(80)`
- `error_message VARCHAR(500)`

### scan_result
- `id UUID PRIMARY KEY`
- `job_id UUID UNIQUE REFERENCES scan_job(id)`
- `engine_name VARCHAR(100) NOT NULL`
- `engine_version VARCHAR(100)`
- `signature_version VARCHAR(100)`
- `verdict VARCHAR(30) NOT NULL`
- `threat_name VARCHAR(255)`
- `scanned_at TIMESTAMPTZ NOT NULL`
- `duration_ms BIGINT`

### audit_event
- `id UUID PRIMARY KEY`
- `actor_id UUID`
- `event_type VARCHAR(100) NOT NULL`
- `resource_id UUID`
- `created_at TIMESTAMPTZ NOT NULL`
- `details JSONB`

## Indexes
- `scanned_file(owner_id, created_at DESC)`
- `scanned_file(sha256)`
- `scan_job(status, created_at)`
- `scan_result(scanned_at DESC)`
- Unique constraints for user email, storage key, and one result per job.

## SQL starter
See `starter/schema.sql`.

## Data rules
- Store timestamps in UTC (`TIMESTAMPTZ`).
- Use UUIDs for externally exposed identifiers.
- Never store passwords in plain text.
- Avoid logging file contents, tokens, passwords, or sensitive filenames.
- Decide retention periods before launch and implement deletion for both bytes and metadata.
