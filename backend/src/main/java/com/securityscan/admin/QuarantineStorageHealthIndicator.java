package com.securityscan.admin;

import com.securityscan.file.FileStorageService;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

@Component("quarantineStorage")
public class QuarantineStorageHealthIndicator implements HealthIndicator {

    private final FileStorageService storageService;

    public QuarantineStorageHealthIndicator(FileStorageService storageService) {
        this.storageService = storageService;
    }

    @Override
    public Health health() {
        FileStorageService.StorageHealth storage = storageService.checkHealth();
        Health.Builder builder = storage.healthy() ? Health.up() : Health.down();
        return builder
                .withDetail("usableSpaceBytes", storage.usableSpaceBytes())
                .withDetail("message", storage.message())
                .build();
    }
}
