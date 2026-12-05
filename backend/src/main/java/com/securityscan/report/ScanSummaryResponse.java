package com.securityscan.report;

public record ScanSummaryResponse(
        long totalScans,
        long cleanByEngine,
        long threatsDetected,
        long scanErrors,
        long inProgress,
        long rejected
) {
}
