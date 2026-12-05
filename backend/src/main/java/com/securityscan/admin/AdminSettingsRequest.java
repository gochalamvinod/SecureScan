package com.securityscan.admin;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;

public record AdminSettingsRequest(
        @Min(value = 1024, message = "maxFileSizeBytes must be at least 1024 bytes")
        long maxFileSizeBytes,

        @Min(value = 1, message = "retentionDays must be at least 1 day")
        @Max(value = 3650, message = "retentionDays must not exceed 3650 days")
        int retentionDays
) {
}
