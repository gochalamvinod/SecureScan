package com.securityscan.retention;

import com.securityscan.common.AuditService;
import com.securityscan.file.FileDeletionService;
import com.securityscan.file.ScannedFile;
import com.securityscan.file.ScannedFileRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class RetentionService {

    private static final Logger log = LoggerFactory.getLogger(RetentionService.class);

    private final ScannedFileRepository fileRepository;
    private final FileDeletionService fileDeletionService;
    private final AuditService auditService;

    public RetentionService(
            ScannedFileRepository fileRepository,
            FileDeletionService fileDeletionService,
            AuditService auditService) {
        this.fileRepository = fileRepository;
        this.fileDeletionService = fileDeletionService;
        this.auditService = auditService;
    }

    @Scheduled(cron = "${app.retention.cleanup-cron:0 0 * * * *}")
    @Transactional
    public int purgeExpiredFilesScheduled() {
        return purgeExpiredFiles(null);
    }

    @Transactional
    public int purgeExpiredFiles(UUID triggeredByActorId) {
        Instant now = Instant.now();
        List<ScannedFile> expired = fileRepository.findByExpiresAtBeforeAndDeletedFromStorageFalse(now);
        if (expired.isEmpty()) {
            return 0;
        }

        int deletedCount = 0;
        for (ScannedFile file : expired) {
            fileDeletionService.deleteFileAndRelatedData(file);
            deletedCount++;
        }

        log.info("Retention cleanup removed {} expired files and metadata records", deletedCount);
        auditService.record(triggeredByActorId, "RETENTION_CLEANUP", null, Map.of(
                "deletedCount", deletedCount
        ));
        return deletedCount;
    }
}
