package com.securityscan.admin;

import com.securityscan.engine.AntivirusEngine;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

@Component("antivirusEngine")
public class ClamAvHealthIndicator implements HealthIndicator {

    private final AntivirusEngine antivirusEngine;

    public ClamAvHealthIndicator(AntivirusEngine antivirusEngine) {
        this.antivirusEngine = antivirusEngine;
    }

    @Override
    public Health health() {
        AntivirusEngine.EngineHealth status = antivirusEngine.checkHealth();
        Health.Builder builder = status.available() ? Health.up() : Health.down();
        builder.withDetail("engine", status.engineName())
                .withDetail("message", status.message())
                .withDetail("signatureStale", status.signatureStale());
        if (status.engineVersion() != null) {
            builder.withDetail("engineVersion", status.engineVersion());
        }
        if (status.signatureVersion() != null) {
            builder.withDetail("signatureVersion", status.signatureVersion());
        }
        return builder.build();
    }
}
