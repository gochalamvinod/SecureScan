# 11. Local Deployment Guide

## Prerequisites
- Java 21
- Maven 3.9+
- Node.js LTS and npm
- Docker Desktop / Docker Engine
- Git

## Local services
See `starter/docker-compose.yml` for PostgreSQL and ClamAV. Review image tags and configuration before use; update to supported patched versions.

Start services:
```bash
docker compose -f starter/docker-compose.yml up -d
```

Check:
```bash
docker compose -f starter/docker-compose.yml ps
docker compose -f starter/docker-compose.yml logs -f clamav
```

Configure the backend using environment variables:
```text
DB_URL=jdbc:postgresql://localhost:5432/securescan
DB_USERNAME=securescan
DB_PASSWORD=change-me
CLAMAV_HOST=localhost
CLAMAV_PORT=3310
QUARANTINE_DIR=./private-quarantine
MAX_FILE_SIZE_BYTES=10485760
```

Run backend:
```bash
cd backend
./mvnw spring-boot:run
```

Run frontend:
```bash
cd frontend
npm install
npm run dev
```

## Production notes
- Put API behind HTTPS reverse proxy.
- Use private network for scanner traffic.
- Use managed PostgreSQL with backups.
- Use private object storage or encrypted persistent volume.
- Use separate worker deployment and durable queue.
- Set CPU/memory limits for scanner.
- Monitor queue depth, scan duration, failures, signature age, disk usage.
- Use a secrets manager.
- Configure log redaction and retention.
- Perform threat modeling and security review before accepting public uploads.

The included Compose file is a local development baseline, not a production deployment manifest.
