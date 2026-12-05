package com.securityscan.security;

import com.securityscan.admin.AdminHealthService;
import com.securityscan.admin.ClamAvHealthIndicator;
import com.securityscan.admin.QuarantineStorageHealthIndicator;
import com.securityscan.config.AppProperties;
import com.securityscan.engine.AntivirusEngine;
import com.securityscan.file.FileStorageService;
import com.securityscan.report.ScanReportService;
import com.securityscan.report.ScanSummaryResponse;
import com.securityscan.user.AppUser;
import com.securityscan.user.AppUserRepository;
import com.securityscan.user.BootstrapAdminInitializer;
import com.securityscan.user.Role;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.health.contributor.Status;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtException;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SecurityAndHealthUnitTest {

    @Test
    void jwtTokenServiceIssuesParsesAndRejectsTamperedOrShortSecrets() {
        AppProperties shortProps = new AppProperties();
        shortProps.getSecurity().setJwtSecret("too-short");
        assertThatThrownBy(() -> new JwtTokenService(shortProps))
                .isInstanceOf(IllegalStateException.class);

        AppProperties props = new AppProperties();
        props.getSecurity().setJwtSecret("unit-test-jwt-secret-key-at-least-32-bytes-long-123456");
        props.getSecurity().setJwtExpirationSeconds(600);
        JwtTokenService svc = new JwtTokenService(props);

        AppUser user = mock(AppUser.class);
        UUID id = UUID.randomUUID();
        when(user.getId()).thenReturn(id);
        when(user.getEmail()).thenReturn("tester@securityscan.local");
        when(user.getRole()).thenReturn(Role.ADMIN);

        String token = svc.issueToken(user);
        AuthenticatedUser parsed = svc.parseToken(token);
        assertThat(parsed.userId()).isEqualTo(id);
        assertThat(parsed.email()).isEqualTo("tester@securityscan.local");
        assertThat(parsed.role()).isEqualTo(Role.ADMIN);
        assertThat(parsed.isAdmin()).isTrue();

        assertThatThrownBy(() -> svc.parseToken(token + "tampered"))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void bootstrapAdminInitializerRespectsFlagPasswordLengthAndIdempotency() {
        AppUserRepository repo = mock(AppUserRepository.class);
        var encoder = new BCryptPasswordEncoder(4);
        AppProperties props = new AppProperties();

        // Disabled -> no-op
        BootstrapAdminInitializer init = new BootstrapAdminInitializer(props, repo, encoder);
        init.run(new DefaultApplicationArguments());
        verify(repo, never()).save(any());

        // Enabled with weak/short password -> skipped
        props.getBootstrapAdmin().setEnabled(true);
        props.getBootstrapAdmin().setEmail("Admin@SecurityScan.local");
        props.getBootstrapAdmin().setPassword("short");
        init.run(new DefaultApplicationArguments());
        verify(repo, never()).save(any());

        // Valid config, not yet created -> saves ADMIN
        props.getBootstrapAdmin().setPassword("StrongAdminPass123!");
        when(repo.existsByEmailIgnoreCase("admin@securityscan.local")).thenReturn(false);
        init.run(new DefaultApplicationArguments());
        verify(repo).save(any(AppUser.class));
    }

    @Test
    void healthIndicatorsAndAdminHealthServiceReportDegradedAndDownStates() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        AntivirusEngine engine = mock(AntivirusEngine.class);
        FileStorageService storage = mock(FileStorageService.class);
        ScanReportService reportService = mock(ScanReportService.class);
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(2);
        executor.initialize();

        try {
            when(jdbc.queryForObject("SELECT 1", Integer.class)).thenReturn(1);
            when(engine.checkHealth()).thenReturn(
                    new AntivirusEngine.EngineHealth("ClamAV", false, null, null, null, true, "unreachable"));
            when(storage.checkHealth()).thenReturn(
                    new FileStorageService.StorageHealth(true, 1_000_000L, "ok"));
            when(reportService.getGlobalSummary()).thenReturn(new ScanSummaryResponse(5, 3, 1, 1, 0, 0));

            AdminHealthService healthService = new AdminHealthService(
                    jdbc, engine, storage, executor, reportService, new AppProperties());
            var degraded = healthService.inspectHealth();
            assertThat(degraded.overallStatus()).isEqualTo("DEGRADED");

            assertThat(new ClamAvHealthIndicator(engine).health().getStatus()).isEqualTo(Status.DOWN);
            assertThat(new QuarantineStorageHealthIndicator(storage).health().getStatus()).isEqualTo(Status.UP);

            // DB failure -> DOWN
            when(jdbc.queryForObject("SELECT 1", Integer.class)).thenThrow(new RuntimeException("DB offline"));
            assertThat(healthService.inspectHealth().overallStatus()).isEqualTo("DOWN");
        } finally {
            executor.shutdown();
        }
    }
}
