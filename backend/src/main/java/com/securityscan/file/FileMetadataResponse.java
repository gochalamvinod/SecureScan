package com.securityscan.file;

import java.time.Instant;
import java.util.UUID;

public record FileMetadataResponse(
        UUID fileId,
        UUID ownerId,
        String fileName,
        long sizeBytes,
        String sha256,
        String detectedContentType,
        boolean deletedFromStorage,
        Instant createdAt,
        Instant expiresAt,
        Instant deletedAt
) {
}
