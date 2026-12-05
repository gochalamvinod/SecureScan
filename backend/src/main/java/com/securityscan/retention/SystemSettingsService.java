package com.securityscan.retention;

import com.securityscan.common.AuditService;
import com.securityscan.common.BadRequestException;
import com.securityscan.config.AppProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

@Service
public class SystemSettingsService {

    private final SystemSettingsRepository repository;
    private final AppProperties properties;
    private final AuditService auditService;

    public SystemSettingsService(
            SystemSettingsRepository repository,
            AppProperties properties,
            AuditService auditService) {
        this.repository = repository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional
    public SystemSettings getCurrentSettings() {
        return repository.findById(SystemSettings.DEFAULT_ID)
                .orElseGet(() -> repository.save(new SystemSettings(
                        SystemSettings.DEFAULT_ID,
                        properties.getMaxFileSizeBytes(),
                        properties.getRetention().getDefaultDays(),
                        Instant.now(),
                        null
                )));
    }

    @Transactional
    public SystemSettings updateSettings(long maxFileSizeBytes, int retentionDays, UUID adminId) {
        if (maxFileSizeBytes < 1024 || maxFileSizeBytes > properties.getMaxHardFileSizeBytes()) {
            throw new BadRequestException(
                    "INVALID_SETTINGS",
                    "maxFileSizeBytes must be between 1024 and " + properties.getMaxHardFileSizeBytes());
        }
        if (retentionDays < 1 || retentionDays > 3650) {
            throw new BadRequestException(
                    "INVALID_SETTINGS",
                    "retentionDays must be between 1 and 3650");
        }

        SystemSettings settings = getCurrentSettings();
        long previousMax = settings.getMaxFileSizeBytes();
        int previousRetention = settings.getRetentionDays();

        settings.setMaxFileSizeBytes(maxFileSizeBytes);
        settings.setRetentionDays(retentionDays);
        settings.setUpdatedAt(Instant.now());
        settings.setUpdatedBy(adminId);
        SystemSettings saved = repository.save(settings);

        auditService.record(adminId, "ADMIN_SETTINGS_UPDATED", null, Map.of(
                "previousMaxFileSizeBytes", previousMax,
                "newMaxFileSizeBytes", maxFileSizeBytes,
                "previousRetentionDays", previousRetention,
                "newRetentionDays", retentionDays
        ));
        return saved;
    }
}
