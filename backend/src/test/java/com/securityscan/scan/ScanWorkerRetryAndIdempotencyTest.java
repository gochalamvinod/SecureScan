package com.securityscan.scan;

import com.securityscan.config.AppProperties;
import com.securityscan.engine.AntivirusEngine;
import com.securityscan.engine.ScanEngineException;
import com.securityscan.file.FileStorageService;
import org.junit.jupiter.api.Test;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.nio.file.Path;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ScanWorkerRetryAndIdempotencyTest {

    @Test
    void idempotentClaimSkipsExecutionWhenAlreadyClaimed() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(10);
        executor.initialize();

        ScheduledExecutorService retryScheduler = Executors.newSingleThreadScheduledExecutor();
        try {
            ScanJobStateService stateService = mock(ScanJobStateService.class);
            ScanJobRepository jobRepo = mock(ScanJobRepository.class);
            FileStorageService storage = mock(FileStorageService.class);
            AntivirusEngine engine = mock(AntivirusEngine.class);
            ScanEventBroadcaster broadcaster = new ScanEventBroadcaster();
            AppProperties props = new AppProperties();

            UUID jobId = UUID.randomUUID();
            when(stateService.claimJob(jobId)).thenReturn(Optional.empty());

            ScanWorkerService worker = new ScanWorkerService(
                    executor, retryScheduler, stateService, jobRepo, storage, engine, broadcaster, props);
            worker.processJob(jobId);

            verify(engine, never()).scan(any());
            verify(stateService, never()).completeSuccess(any(), any());
        } finally {
            executor.shutdown();
            retryScheduler.shutdownNow();
        }
    }

    @Test
    void transientFailureRetriesThenTransitionsToScanErrorAfterMaxAttempts() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(10);
        executor.initialize();

        ScheduledExecutorService retryScheduler = Executors.newSingleThreadScheduledExecutor();
        try {
            ScanJobStateService stateService = mock(ScanJobStateService.class);
            ScanJobRepository jobRepo = mock(ScanJobRepository.class);
            FileStorageService storage = mock(FileStorageService.class);
            AntivirusEngine engine = mock(AntivirusEngine.class);
            ScanEventBroadcaster broadcaster = new ScanEventBroadcaster();
            AppProperties props = new AppProperties();
            props.getScanner().setMaxAttempts(2);
            props.getScanner().setRetryBackoffMs(5000);

            UUID jobId = UUID.randomUUID();
            UUID fileId = UUID.randomUUID();
            UUID ownerId = UUID.randomUUID();

            when(storage.resolveForScan("key-1")).thenReturn(Path.of("key-1"));
            when(engine.scan(any())).thenThrow(new ScanEngineException("SCANNER_TIMEOUT", "Timed out", true));

            // Attempt 1 -> requeueForRetry
            when(stateService.claimJob(jobId))
                    .thenReturn(Optional.of(new ScanJobStateService.ClaimedJob(jobId, fileId, ownerId, "key-1", 1)));

            ScanWorkerService worker = new ScanWorkerService(
                    executor, retryScheduler, stateService, jobRepo, storage, engine, broadcaster, props);
            worker.processJob(jobId);

            verify(stateService, times(1)).requeueForRetry(eq(jobId), eq("SCANNER_TIMEOUT"), any());
            verify(stateService, never()).failJob(any(), any(), any(), any(), anyLong());

            // Attempt 2 (final) -> failJob
            when(stateService.claimJob(jobId))
                    .thenReturn(Optional.of(new ScanJobStateService.ClaimedJob(jobId, fileId, ownerId, "key-1", 2)));
            worker.processJob(jobId);

            verify(stateService, times(1)).failJob(eq(jobId), eq("ClamAV"), eq("SCANNER_TIMEOUT"), any(), anyLong());
        } finally {
            executor.shutdown();
            retryScheduler.shutdownNow();
        }
    }

    @Test
    void queueSaturationLeavesJobQueuedWithoutThrowing() throws Exception {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(1);
        executor.setRejectedExecutionHandler(new ThreadPoolExecutor.AbortPolicy());
        executor.initialize();

        ScheduledExecutorService retryScheduler = Executors.newSingleThreadScheduledExecutor();
        CountDownLatch gate = new CountDownLatch(1);
        try {
            executor.execute(() -> {
                try {
                    gate.await(2, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                }
            });
            // Fill the single queue slot
            executor.execute(() -> {});

            ScanJobStateService stateService = mock(ScanJobStateService.class);
            ScanJobRepository jobRepo = mock(ScanJobRepository.class);
            FileStorageService storage = mock(FileStorageService.class);
            AntivirusEngine engine = mock(AntivirusEngine.class);
            ScanEventBroadcaster broadcaster = new ScanEventBroadcaster();
            AppProperties props = new AppProperties();

            ScanWorkerService worker = new ScanWorkerService(
                    executor, retryScheduler, stateService, jobRepo, storage, engine, broadcaster, props);

            // Must catch TaskRejectedException cleanly without throwing
            worker.dispatch(UUID.randomUUID());
            assertThat(executor.getThreadPoolExecutor().getQueue().size()).isEqualTo(1);
        } finally {
            gate.countDown();
            executor.shutdown();
            retryScheduler.shutdownNow();
        }
    }
}
