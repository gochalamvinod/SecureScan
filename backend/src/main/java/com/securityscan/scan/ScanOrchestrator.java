package com.securityscan.scan;

import com.securityscan.common.AuditService;
import com.securityscan.common.TooManyRequestsException;
import com.securityscan.config.AppProperties;
import com.securityscan.file.FileIntakeValidator;
import com.securityscan.file.FileStorageService;
import com.securityscan.file.FileUploadResponse;
import com.securityscan.file.ScannedFile;
import com.securityscan.retention.SystemSettings;
import com.securityscan.retention.SystemSettingsService;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class ScanOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(ScanOrchestrator.class);

    private final FileIntakeValidator validator;
    private final FileStorageService storageService;
    private final SystemSettingsService settingsService;
    private final ScanJobRepository jobRepository;
    private final ScanJobStateService stateService;
    private final ScanWorkerService workerService;
    private final AuditService auditService;
    private final AppProperties properties;
    private final MeterRegistry meterRegistry;
    private final TransactionTemplate transactionTemplate;

    public ScanOrchestrator(
            FileIntakeValidator validator,
            FileStorageService storageService,
            SystemSettingsService settingsService,
            ScanJobRepository jobRepository,
            ScanJobStateService stateService,
            ScanWorkerService workerService,
            AuditService auditService,
            AppProperties properties,
            MeterRegistry meterRegistry,
            TransactionTemplate transactionTemplate) {
        this.validator = validator;
        this.storageService = storageService;
        this.settingsService = settingsService;
        this.jobRepository = jobRepository;
        this.stateService = stateService;
        this.workerService = workerService;
        this.auditService = auditService;
        this.properties = properties;
        this.meterRegistry = meterRegistry;
        this.transactionTemplate = transactionTemplate;
    }

    public FileUploadResponse acceptUpload(MultipartFile multipartFile, UUID ownerId) {
        long activeCount = jobRepository.countByOwnerIdAndStatusIn(
                ownerId, List.of(ScanStatus.QUEUED, ScanStatus.SCANNING));
        if (activeCount >= properties.getUpload().getMaxActiveJobsPerUser()) {
            meterRegistry.counter("securescan.uploads.total", "outcome", "rejected_quota").increment();
            throw new TooManyRequestsException("ACTIVE_SCAN_QUOTA_EXCEEDED",
                    "You have reached the maximum number of concurrent active scans");
        }

        FileIntakeValidator.ValidationMetadata meta;
        try {
            meta = validator.validateFilenameAndMetadata(
                    multipartFile.getOriginalFilename(),
                    multipartFile.getContentType());
        } catch (RuntimeException ex) {
            meterRegistry.counter("securescan.uploads.total", "outcome", "rejected_validation").increment();
            throw ex;
        }

        SystemSettings settings = settingsService.getCurrentSettings();
        FileStorageService.StoredFile stored = storeStream(multipartFile, settings.getMaxFileSizeBytes());

        try {
            String detectedType = validator.inspectStoredContent(
                    stored.path(), meta.extension(), stored.sizeBytes());

            Instant now = Instant.now();
            Instant expiresAt = now.plus(settings.getRetentionDays(), ChronoUnit.DAYS);

            ScannedFile fileEntity = new ScannedFile(
                    ownerId,
                    meta.sanitizedFilename(),
                    stored.storageKey(),
                    stored.sizeBytes(),
                    stored.sha256(),
                    detectedType,
                    now,
                    expiresAt
            );

            ScanJob job = transactionTemplate.execute(status -> {
                ScanJob saved = stateService.createFileAndQueuedJob(fileEntity);
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        workerService.dispatch(saved.getId());
                    }
                });
                return saved;
            });

            if (job == null) {
                throw new IllegalStateException("Transaction failed to create scan job");
            }

            meterRegistry.counter("securescan.uploads.total", "outcome", "accepted").increment();
            auditService.record(ownerId, "FILE_UPLOADED", job.getId(), Map.of(
                    "fileId", job.getFile().getId().toString(),
                    "sizeBytes", stored.sizeBytes(),
                    "sha256", stored.sha256()
            ));

            return new FileUploadResponse(
                    job.getFile().getId(),
                    job.getId(),
                    job.getStatus().name(),
                    "File accepted for scanning"
            );
        } catch (RuntimeException ex) {
            // Compensating cleanup: database transactions do not roll back filesystem writes.
            log.warn("Cleaning up quarantined file {} after intake/persistence failure: {}",
                    stored.storageKey(), ex.getMessage());
            storageService.delete(stored.storageKey());
            meterRegistry.counter("securescan.uploads.total", "outcome", "rejected_intake").increment();
            throw ex;
        }
    }

    private FileStorageService.StoredFile storeStream(MultipartFile multipartFile, long maxBytes) {
        try (InputStream in = multipartFile.getInputStream()) {
            return storageService.store(in, maxBytes);
        } catch (IOException ex) {
            meterRegistry.counter("securescan.uploads.total", "outcome", "rejected_io").increment();
            throw new IllegalStateException("Unable to read uploaded multipart stream", ex);
        }
    }
}
