package com.securityscan.report;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.UUID;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ScanDetailResponse(
        UUID scanId,
        UUID fileId,
        String fileName,
        long sizeBytes,
        String sha256,
        String detectedContentType,
        String status,
        String verdict,
        String threatName,
        String engine,
        String engineVersion,
        String signatureVersion,
        String errorCode,
        String errorMessage,
        int attemptCount,
        Instant createdAt,
        Instant startedAt,
        Instant scannedAt,
        Instant expiresAt,
        Long durationMs,
        String disclaimer
) {
}
