package com.securityscan.admin;

import com.securityscan.report.ScanSummaryResponse;

import java.time.Instant;

public record AdminHealthResponse(
        String overallStatus,
        DatabaseHealth database,
        ScannerHealth scanner,
        StorageHealth storage,
        WorkerHealth worker,
        ScanSummaryResponse scanSummary,
        Instant checkedAt
) {
    public record DatabaseHealth(boolean healthy, String message) {}

    public record ScannerHealth(
            String engineName,
            boolean available,
            String engineVersion,
            String signatureVersion,
            Instant signatureUpdatedAt,
            boolean signatureStale,
            String message
    ) {}

    public record StorageHealth(boolean healthy, long usableSpaceBytes, String message) {}

    public record WorkerHealth(
            int activeThreads,
            int poolSize,
            int maxPoolSize,
            int queuedTasks
    ) {}
}
