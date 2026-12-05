CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE app_user (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(30) NOT NULL DEFAULT 'USER' CHECK (role IN ('USER', 'ADMIN')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_app_user_lower_email ON app_user (LOWER(email));

CREATE TABLE scanned_file (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    original_name VARCHAR(255) NOT NULL,
    storage_key VARCHAR(100) NOT NULL UNIQUE,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256 CHAR(64) NOT NULL,
    detected_content_type VARCHAR(150),
    deleted_from_storage BOOLEAN NOT NULL DEFAULT FALSE,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ
);

CREATE INDEX idx_scanned_file_owner_created ON scanned_file (owner_id, created_at DESC);
CREATE INDEX idx_scanned_file_sha256 ON scanned_file (sha256);
CREATE INDEX idx_scanned_file_expires_at ON scanned_file (expires_at) WHERE deleted_from_storage = FALSE;

CREATE TABLE scan_job (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id UUID NOT NULL REFERENCES scanned_file(id) ON DELETE CASCADE,
    status VARCHAR(30) NOT NULL CHECK (
        status IN ('QUEUED', 'SCANNING', 'CLEAN_BY_ENGINE', 'THREAT_DETECTED', 'SCAN_ERROR', 'REJECTED')
    ),
    attempt_count INT NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    error_code VARCHAR(80),
    error_message VARCHAR(500)
);

CREATE INDEX idx_scan_job_status_created ON scan_job (status, created_at);
CREATE INDEX idx_scan_job_file_id ON scan_job (file_id);

CREATE TABLE scan_result (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id UUID NOT NULL UNIQUE REFERENCES scan_job(id) ON DELETE CASCADE,
    engine_name VARCHAR(100) NOT NULL,
    engine_version VARCHAR(100),
    signature_version VARCHAR(100),
    verdict VARCHAR(30) NOT NULL CHECK (
        verdict IN ('NO_KNOWN_THREAT_DETECTED', 'THREAT_DETECTED', 'SCAN_ERROR', 'REJECTED')
    ),
    threat_name VARCHAR(255),
    scanned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms BIGINT CHECK (duration_ms IS NULL OR duration_ms >= 0)
);

CREATE INDEX idx_scan_result_scanned_at ON scan_result (scanned_at DESC);

CREATE TABLE audit_event (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id UUID,
    event_type VARCHAR(100) NOT NULL,
    resource_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    details JSONB
);

CREATE INDEX idx_audit_event_created_at ON audit_event (created_at DESC);
CREATE INDEX idx_audit_event_actor_created ON audit_event (actor_id, created_at DESC);
CREATE INDEX idx_audit_event_details_gin ON audit_event USING GIN (details);

CREATE TABLE system_settings (
    id VARCHAR(50) PRIMARY KEY,
    max_file_size_bytes BIGINT NOT NULL CHECK (max_file_size_bytes > 0),
    retention_days INT NOT NULL CHECK (retention_days >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by UUID REFERENCES app_user(id) ON DELETE SET NULL
);

INSERT INTO system_settings (id, max_file_size_bytes, retention_days)
VALUES ('DEFAULT', 10485760, 30);
