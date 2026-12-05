package com.securityscan.admin;

import com.securityscan.config.AppProperties;
import com.securityscan.engine.AntivirusEngine;
import com.securityscan.file.FileStorageService;
import com.securityscan.report.ScanReportService;
import com.securityscan.report.ScanSummaryResponse;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Service;

import java.time.Instant;

@Service
public class AdminHealthService {

    private final JdbcTemplate jdbcTemplate;
    private final AntivirusEngine antivirusEngine;
    private final FileStorageService storageService;
    private final ThreadPoolTaskExecutor scanExecutor;
    private final ScanReportService reportService;
    private final AppProperties properties;

    public AdminHealthService(
            JdbcTemplate jdbcTemplate,
            AntivirusEngine antivirusEngine,
            FileStorageService storageService,
            @Qualifier("scanTaskExecutor") ThreadPoolTaskExecutor scanExecutor,
            ScanReportService reportService,
            AppProperties properties) {
        this.jdbcTemplate = jdbcTemplate;
        this.antivirusEngine = antivirusEngine;
        this.storageService = storageService;
        this.scanExecutor = scanExecutor;
        this.reportService = reportService;
        this.properties = properties;
    }

    public AdminHealthResponse inspectHealth() {
        AdminHealthResponse.DatabaseHealth dbHealth = checkDatabase();
        AntivirusEngine.EngineHealth engine = antivirusEngine.checkHealth();
        FileStorageService.StorageHealth storage = storageService.checkHealth();

        var pool = scanExecutor.getThreadPoolExecutor();
        AdminHealthResponse.WorkerHealth workerHealth = new AdminHealthResponse.WorkerHealth(
                scanExecutor.getActiveCount(),
                pool.getPoolSize(),
                pool.getMaximumPoolSize(),
                pool.getQueue().size()
        );

        String overall;
        if (!dbHealth.healthy() || !storage.healthy()) {
            overall = "DOWN";
        } else if (!engine.available() || engine.signatureStale()) {
            overall = "DEGRADED";
        } else {
            overall = "UP";
        }

        ScanSummaryResponse summary = reportService.getGlobalSummary();
        return new AdminHealthResponse(
                overall,
                dbHealth,
                new AdminHealthResponse.ScannerHealth(
                        engine.engineName(),
                        engine.available(),
                        engine.engineVersion(),
                        engine.signatureVersion(),
                        engine.signatureUpdatedAt(),
                        engine.signatureStale(),
                        engine.message()
                ),
                new AdminHealthResponse.StorageHealth(
                        storage.healthy(),
                        storage.usableSpaceBytes(),
                        storage.message()
                ),
                workerHealth,
                summary,
                Instant.now()
        );
    }

    private AdminHealthResponse.DatabaseHealth checkDatabase() {
        try {
            Integer result = jdbcTemplate.queryForObject("SELECT 1", Integer.class);
            boolean ok = result != null && result == 1;
            return new AdminHealthResponse.DatabaseHealth(ok, ok ? "Database connection healthy" : "Unexpected ping result");
        } catch (Exception ex) {
            return new AdminHealthResponse.DatabaseHealth(false, "Database error: " + ex.getMessage());
        }
    }
}
