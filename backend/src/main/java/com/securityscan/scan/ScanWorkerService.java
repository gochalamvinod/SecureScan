package com.securityscan.scan;

import com.securityscan.config.AppProperties;
import com.securityscan.engine.AntivirusEngine;
import com.securityscan.engine.ScanEngineException;
import com.securityscan.file.FileStorageService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Service;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@Service
public class ScanWorkerService {

    private static final Logger log = LoggerFactory.getLogger(ScanWorkerService.class);

    private final ThreadPoolTaskExecutor executor;
    private final ScheduledExecutorService retryScheduler;
    private final ScanJobStateService stateService;
    private final ScanJobRepository jobRepository;
    private final FileStorageService storageService;
    private final AntivirusEngine antivirusEngine;
    private final ScanEventBroadcaster broadcaster;
    private final AppProperties properties;

    public ScanWorkerService(
            @Qualifier("scanTaskExecutor") ThreadPoolTaskExecutor executor,
            ScheduledExecutorService retryScheduler,
            ScanJobStateService stateService,
            ScanJobRepository jobRepository,
            FileStorageService storageService,
            AntivirusEngine antivirusEngine,
            ScanEventBroadcaster broadcaster,
            AppProperties properties) {
        this.executor = executor;
        this.retryScheduler = retryScheduler;
        this.stateService = stateService;
        this.jobRepository = jobRepository;
        this.storageService = storageService;
        this.antivirusEngine = antivirusEngine;
        this.broadcaster = broadcaster;
        this.properties = properties;
    }

    public void dispatch(UUID jobId) {
        try {
            executor.execute(() -> processJob(jobId));
        } catch (TaskRejectedException ex) {
            log.warn("Scan worker queue saturated; job {} remains QUEUED for scheduled pickup", jobId);
        }
    }

    public void processJob(UUID jobId) {
        Optional<ScanJobStateService.ClaimedJob> claimedOpt = stateService.claimJob(jobId);
        if (claimedOpt.isEmpty()) {
            return;
        }
        ScanJobStateService.ClaimedJob claimed = claimedOpt.get();
        broadcaster.publish(jobId, ScanStatus.SCANNING);

        long startMs = System.currentTimeMillis();
        try {
            Path quarantinedFile = storageService.resolveForScan(claimed.storageKey());
            AntivirusEngine.ScanEngineResult result = antivirusEngine.scan(quarantinedFile);
            ScanStatus finalStatus = stateService.completeSuccess(jobId, result);
            broadcaster.publish(jobId, finalStatus);
        } catch (ScanEngineException ex) {
            long elapsed = System.currentTimeMillis() - startMs;
            handleEngineFailure(claimed, ex.getErrorCode(), ex.getMessage(), ex.isTransientFailure(), elapsed);
        } catch (Exception ex) {
            long elapsed = System.currentTimeMillis() - startMs;
            log.error("Unexpected failure while scanning job {}", jobId, ex);
            handleEngineFailure(claimed, "INTERNAL_SCAN_ERROR", "Unexpected scanner execution failure", false, elapsed);
        }
    }

    @Scheduled(fixedDelayString = "${app.scanner.pending-poll-ms:5000}")
    public void recoverQueuedJobs() {
        Instant cutoff = Instant.now().minusSeconds(2);
        List<ScanJob> pending = jobRepository.findTop50ByStatusAndCreatedAtBeforeOrderByCreatedAtAsc(
                ScanStatus.QUEUED, cutoff);
        for (ScanJob job : pending) {
            dispatch(job.getId());
        }
    }

    private void handleEngineFailure(
            ScanJobStateService.ClaimedJob claimed,
            String errorCode,
            String errorMessage,
            boolean transientFailure,
            long durationMs) {
        int maxAttempts = properties.getScanner().getMaxAttempts();
        if (transientFailure && claimed.attemptCount() < maxAttempts) {
            stateService.requeueForRetry(claimed.jobId(), errorCode, errorMessage);
            broadcaster.publish(claimed.jobId(), ScanStatus.QUEUED);
            long delayMs = properties.getScanner().getRetryBackoffMs() * claimed.attemptCount();
            log.warn("Transient scan failure on job {} (attempt {}/{}), retrying in {}ms: {}",
                    claimed.jobId(), claimed.attemptCount(), maxAttempts, delayMs, errorCode);
            retryScheduler.schedule(() -> dispatch(claimed.jobId()), delayMs, TimeUnit.MILLISECONDS);
            return;
        }

        String engineName = properties.getScanner().getMode().equalsIgnoreCase("mock") ? "MockClamAV" : "ClamAV";
        stateService.failJob(claimed.jobId(), engineName, errorCode, errorMessage, durationMs);
        broadcaster.publish(claimed.jobId(), ScanStatus.SCAN_ERROR);
    }
}
