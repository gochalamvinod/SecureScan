package com.securityscan.engine;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

@Component
@ConditionalOnProperty(name = "app.scanner.mode", havingValue = "mock")
public class MockAntivirusEngine implements AntivirusEngine {

    // Base64-encoded EICAR standard antivirus test signature to avoid storing plain signature literals unnecessarily.
    private static final String EICAR_SIGNATURE = new String(
            Base64.getDecoder().decode("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="),
            StandardCharsets.US_ASCII
    );

    private final AtomicReference<SimulatedFailure> nextFailure = new AtomicReference<>();
    private final AtomicReference<String> nextThreat = new AtomicReference<>();

    @Override
    public ScanEngineResult scan(Path quarantinedFile) {
        long start = System.currentTimeMillis();
        SimulatedFailure failure = nextFailure.getAndSet(null);
        if (failure != null) {
            throw new ScanEngineException(failure.errorCode(), failure.message(), failure.transientFailure());
        }

        String forcedThreat = nextThreat.getAndSet(null);
        if (forcedThreat != null) {
            return new ScanEngineResult(
                    "MockClamAV",
                    "1.4.2-mock",
                    "27481",
                    true,
                    forcedThreat,
                    Math.max(5L, System.currentTimeMillis() - start)
            );
        }

        try {
            byte[] prefix = Files.readAllBytes(quarantinedFile);
            String text = new String(prefix, StandardCharsets.UTF_8);
            if (text.contains(EICAR_SIGNATURE)) {
                return new ScanEngineResult(
                        "MockClamAV",
                        "1.4.2-mock",
                        "27481",
                        true,
                        "Eicar-Signature",
                        Math.max(5L, System.currentTimeMillis() - start)
                );
            }
            return new ScanEngineResult(
                    "MockClamAV",
                    "1.4.2-mock",
                    "27481",
                    false,
                    null,
                    Math.max(5L, System.currentTimeMillis() - start)
            );
        } catch (IOException ex) {
            throw new ScanEngineException("MOCK_IO_ERROR", "Failed to read quarantined file", true, ex);
        }
    }

    @Override
    public EngineHealth checkHealth() {
        return new EngineHealth(
                "MockClamAV",
                true,
                "1.4.2-mock",
                "27481",
                Instant.now(),
                false,
                "Mock antivirus engine active (for testing / local offline mode)"
        );
    }

    public void simulateNextFailure(String errorCode, String message, boolean transientFailure) {
        nextFailure.set(new SimulatedFailure(errorCode, message, transientFailure));
    }

    public void simulateNextThreat(String threatName) {
        nextThreat.set(threatName);
    }

    public void clearSimulatedFailure() {
        nextFailure.set(null);
        nextThreat.set(null);
    }

    private record SimulatedFailure(String errorCode, String message, boolean transientFailure) {}
}
