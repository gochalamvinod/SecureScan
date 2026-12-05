# 5. REST API Specification

Base path: `/api/v1`

All endpoints except health and authentication require authentication. Apply owner checks to every file and scan lookup.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/auth/register` | Create account |
| POST | `/auth/login` | Authenticate |
| POST | `/files` | Upload a file; returns 202 |
| GET | `/scans/{scanId}` | Get scan status/result |
| GET | `/scans` | List current user's scans |
| GET | `/files/{fileId}` | Get file metadata |
| DELETE | `/files/{fileId}` | Request deletion |
| GET | `/scans/{scanId}/report` | Get report JSON |
| GET | `/admin/health` | Admin-only component health |

## Upload request
`multipart/form-data`, field name: `file`.

Response: `202 Accepted`

```json
{
  "fileId": "b2c8c2b7-0b3c-4d64-a0aa-08b40a7f91a1",
  "scanId": "9b70d1f3-4c5c-4bd1-81d4-1fbfbe3e71e0",
  "status": "QUEUED",
  "message": "File accepted for scanning"
}
```

## Scan response
```json
{
  "scanId": "9b70d1f3-4c5c-4bd1-81d4-1fbfbe3e71e0",
  "fileName": "invoice.pdf",
  "sizeBytes": 48210,
  "sha256": "64-character-hex-digest",
  "status": "CLEAN_BY_ENGINE",
  "verdict": "NO_KNOWN_THREAT_DETECTED",
  "engine": "ClamAV",
  "engineVersion": "reported-by-engine",
  "signatureVersion": "reported-by-engine",
  "scannedAt": "2026-01-01T10:00:00Z",
  "durationMs": 430
}
```

## Error response
```json
{
  "timestamp": "2026-01-01T10:00:00Z",
  "status": 413,
  "code": "FILE_TOO_LARGE",
  "message": "The uploaded file exceeds the configured limit",
  "path": "/api/v1/files"
}
```

## Status semantics
- `QUEUED`: accepted, awaiting worker.
- `SCANNING`: scanner is processing the file.
- `CLEAN_BY_ENGINE`: this engine found no known detection.
- `THREAT_DETECTED`: engine reported a detection.
- `SCAN_ERROR`: engine unavailable, timeout, or unexpected result.
- `REJECTED`: upload failed validation.

Do not label `CLEAN_BY_ENGINE` as "guaranteed safe".
