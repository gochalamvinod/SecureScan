package com.securityscan;

import com.securityscan.file.ScannedFile;
import com.securityscan.report.ScanReportService;
import com.securityscan.retention.SystemSettingsService;
import com.securityscan.scan.ScanJobStateService;
import com.securityscan.scan.ScanStatus;
import com.securityscan.security.AuthenticatedUser;
import com.securityscan.user.AppUser;
import com.securityscan.user.AppUserRepository;
import com.securityscan.user.Role;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers(disabledWithoutDocker = true)
@EnabledIf("isDockerAvailable")
@SpringBootTest
@ActiveProfiles("postgres-it")
class PostgresFlywayTestcontainersIT {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine");

    @Autowired
    private SystemSettingsService settingsService;

    @Autowired
    private AppUserRepository userRepository;

    @Autowired
    private ScanJobStateService jobStateService;

    @Autowired
    private ScanReportService reportService;

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("app.scanner.mode", () -> "mock");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "validate");
        registry.add("spring.flyway.enabled", () -> "true");
    }

    static boolean isDockerAvailable() {
        try {
            return DockerClientFactory.instance().isDockerAvailable();
        } catch (Throwable ex) {
            return false;
        }
    }

    @Test
    void flywayMigrationAndPostgresHistoryQueriesSucceed() {
        var settings = settingsService.getCurrentSettings();
        assertThat(settings.getMaxFileSizeBytes()).isEqualTo(104_857_600L);
        assertThat(settings.getRetentionDays()).isEqualTo(30);

        AppUser user = userRepository.save(new AppUser(
                "pg-" + UUID.randomUUID() + "@example.com",
                "$2a$12$dummyhashvalue0000000000000000000000000000000000000",
                Role.USER,
                Instant.now()
        ));

        ScannedFile file = new ScannedFile(
                user.getId(),
                "invoice-q4.pdf",
                UUID.randomUUID().toString(),
                2048L,
                "b".repeat(64),
                "application/pdf",
                Instant.now(),
                Instant.now().plusSeconds(3600)
        );
        jobStateService.createFileAndQueuedJob(file);

        AuthenticatedUser principal = new AuthenticatedUser(user.getId(), user.getEmail(), user.getRole());

        assertThat(reportService.listUserScans(principal, null, null, 0, 20).totalElements()).isEqualTo(1);
        assertThat(reportService.listUserScans(principal, ScanStatus.QUEUED, null, 0, 20).totalElements()).isEqualTo(1);
        assertThat(reportService.listUserScans(principal, null, "invoice", 0, 20).totalElements()).isEqualTo(1);
        assertThat(reportService.listUserScans(principal, ScanStatus.QUEUED, "invoice", 0, 20).totalElements()).isEqualTo(1);
    }
}
