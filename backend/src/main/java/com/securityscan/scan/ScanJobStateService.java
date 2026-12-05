package com.securityscan.scan;

import com.securityscan.common.AuditService;
import com.securityscan.engine.AntivirusEngine;
import com.securityscan.file.ScannedFile;
import com.securityscan.file.ScannedFileRepository;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

@Service
public class ScanJobStateService {

    private final ScannedFileRepository fileRepository;
    private final ScanJobRepository jobRepository;
    private final ScanResultRepository resultRepository;
    private final AuditService auditService;
    private final MeterRegistry meterRegistry;

    public ScanJobStateService(
            ScannedFileRepository fileRepository,
            ScanJobRepository jobRepository,
            ScanResultRepository resultRepository,
            AuditService auditService,
            MeterRegistry meterRegistry) {
        this.fileRepository = fileRepository;
        this.jobRepository = jobRepository;
        this.resultRepository = resultRepository;
        this.auditService = auditService;
        this.meterRegistry = meterRegistry;
    }

    @Transactional
    public ScanJob createFileAndQueuedJob(ScannedFile file) {
        ScannedFile savedFile = fileRepository.save(file);
        ScanJob job = new ScanJob(savedFile, ScanStatus.QUEUED, savedFile.getCreatedAt());
        return jobRepository.save(job);
    }

    @Transactional
    public Optional<ClaimedJob> claimJob(UUID jobId) {
        int updated = jobRepository.claimJobAtomically(
                jobId, ScanStatus.QUEUED, ScanStatus.SCANNING, Instant.now());
        if (updated == 0) {
            return Optional.empty();
        }
        ScanJob job = jobRepository.findByIdWithFile(jobId)
                .orElseThrow(() -> new IllegalStateException("Claimed job vanished: " + jobId));
        return Optional.of(new ClaimedJob(
                job.getId(),
                job.getFile().getId(),
                job.getFile().getOwnerId(),
                job.getFile().getStorageKey(),
                job.getAttemptCount()
        ));
    }

    @Transactional
    public ScanStatus completeSuccess(UUID jobId, AntivirusEngine.ScanEngineResult engineResult) {
        ScanJob job = jobRepository.findByIdWithFile(jobId)
                .orElseThrow(() -> new IllegalStateException("Scan job not found: " + jobId));
        if (job.getStatus() != ScanStatus.SCANNING) {
            return job.getStatus();
        }

        ScanStatus terminalStatus = engineResult.threatDetected()
                ? ScanStatus.THREAT_DETECTED
                : ScanStatus.CLEAN_BY_ENGINE;
        ScanVerdict verdict = engineResult.threatDetected()
                ? ScanVerdict.THREAT_DETECTED
                : ScanVerdict.NO_KNOWN_THREAT_DETECTED;

        Instant now = Instant.now();
        job.transitionTo(terminalStatus);
        job.setCompletedAt(now);
        job.setErrorCode(null);
        job.setErrorMessage(null);
        jobRepository.save(job);

        if (resultRepository.findByJobId(jobId).isEmpty()) {
            resultRepository.save(new ScanResult(
                    job,
                    engineResult.engineName(),
                    engineResult.engineVersion(),
                    engineResult.signatureVersion(),
                    verdict,
                    engineResult.threatName(),
                    now,
                    engineResult.durationMs()
            ));
        }

        meterRegistry.counter("securescan.scans.completed.total", "status", terminalStatus.name()).increment();
        meterRegistry.timer("securescan.scans.duration", "status", terminalStatus.name())
                .record(engineResult.durationMs(), TimeUnit.MILLISECONDS);

        auditService.record(job.getFile().getOwnerId(), "SCAN_COMPLETED", jobId, Map.of(
                "status", terminalStatus.name(),
                "engine", engineResult.engineName(),
                "threatDetected", engineResult.threatDetected()
        ));
        return terminalStatus;
    }

    @Transactional
    public void requeueForRetry(UUID jobId, String errorCode, String errorMessage) {
        ScanJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalStateException("Scan job not found: " + jobId));
        if (job.getStatus() != ScanStatus.SCANNING) {
            return;
        }
        job.transitionTo(ScanStatus.QUEUED);
        job.setErrorCode(truncate(errorCode, 80));
        job.setErrorMessage(truncate(errorMessage, 500));
        jobRepository.save(job);
    }

    @Transactional
    public void failJob(UUID jobId, String engineName, String errorCode, String errorMessage, long durationMs) {
        ScanJob job = jobRepository.findByIdWithFile(jobId)
                .orElseThrow(() -> new IllegalStateException("Scan job not found: " + jobId));
        if (job.getStatus() != ScanStatus.SCANNING) {
            return;
        }
        Instant now = Instant.now();
        job.transitionTo(ScanStatus.SCAN_ERROR);
        job.setCompletedAt(now);
        job.setErrorCode(truncate(errorCode, 80));
        job.setErrorMessage(truncate(errorMessage, 500));
        jobRepository.save(job);

        if (resultRepository.findByJobId(jobId).isEmpty()) {
            resultRepository.save(new ScanResult(
                    job,
                    engineName,
                    null,
                    null,
                    ScanVerdict.SCAN_ERROR,
                    null,
                    now,
                    durationMs
            ));
        }

        meterRegistry.counter("securescan.scans.completed.total", "status", ScanStatus.SCAN_ERROR.name()).increment();
        auditService.record(job.getFile().getOwnerId(), "SCAN_ERROR", jobId, Map.of(
                "errorCode", truncate(errorCode, 80)
        ));
    }

    @Transactional
    public void adminRequeueFailedJob(UUID jobId, UUID adminId) {
        ScanJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalStateException("Scan job not found: " + jobId));
        job.transitionTo(ScanStatus.QUEUED);
        job.setAttemptCount(0);
        job.setStartedAt(null);
        job.setCompletedAt(null);
        job.setErrorCode(null);
        job.setErrorMessage(null);
        resultRepository.deleteByJobId(jobId);
        jobRepository.save(job);

        auditService.record(adminId, "ADMIN_SCAN_RETRY", jobId, Map.of());
    }

    private String truncate(String val, int maxLen) {
        if (val == null) {
            return null;
        }
        return val.length() <= maxLen ? val : val.substring(0, maxLen);
    }

    public record ClaimedJob(
            UUID jobId,
            UUID fileId,
            UUID ownerId,
            String storageKey,
            int attemptCount
    ) {}
}
