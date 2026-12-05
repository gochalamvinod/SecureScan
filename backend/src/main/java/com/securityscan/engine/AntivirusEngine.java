package com.securityscan.engine;

import java.nio.file.Path;
import java.time.Instant;

public interface AntivirusEngine {

    ScanEngineResult scan(Path quarantinedFile);

    EngineHealth checkHealth();

    record ScanEngineResult(
            String engineName,
            String engineVersion,
            String signatureVersion,
            boolean threatDetected,
            String threatName,
            long durationMs
    ) {}

    record EngineHealth(
            String engineName,
            boolean available,
            String engineVersion,
            String signatureVersion,
            Instant signatureUpdatedAt,
            boolean signatureStale,
            String message
    ) {}
}
