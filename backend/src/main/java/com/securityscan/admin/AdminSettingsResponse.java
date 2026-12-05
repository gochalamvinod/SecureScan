package com.securityscan.admin;

import java.time.Instant;
import java.util.UUID;

public record AdminSettingsResponse(
        long maxFileSizeBytes,
        long maxHardFileSizeBytes,
        int retentionDays,
        Instant updatedAt,
        UUID updatedBy
) {
}
