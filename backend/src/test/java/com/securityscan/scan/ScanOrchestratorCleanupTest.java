package com.securityscan.scan;

import com.securityscan.common.AuditService;
import com.securityscan.config.AppProperties;
import com.securityscan.file.FileIntakeValidator;
import com.securityscan.file.FileStorageService;
import com.securityscan.file.LocalQuarantineFileStorageService;
import com.securityscan.retention.SystemSettings;
import com.securityscan.retention.SystemSettingsService;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ScanOrchestratorCleanupTest {

    @TempDir
    Path tempDir;

    @Test
    void deletesStoredQuarantineFileWhenDatabasePersistenceFails() throws Exception {
        AppProperties props = new AppProperties();
        props.setQuarantineDir(tempDir.toString());

        FileStorageService storage = new LocalQuarantineFileStorageService(props);
        FileIntakeValidator validator = new FileIntakeValidator(props);

        SystemSettingsService settingsService = mock(SystemSettingsService.class);
        when(settingsService.getCurrentSettings()).thenReturn(
                new SystemSettings(SystemSettings.DEFAULT_ID, 1024 * 1024L, 30, Instant.now(), null));

        ScanJobRepository jobRepo = mock(ScanJobRepository.class);
        when(jobRepo.countByOwnerIdAndStatusIn(any(), any())).thenReturn(0L);

        ScanJobStateService stateService = mock(ScanJobStateService.class);
        when(stateService.createFileAndQueuedJob(any()))
                .thenThrow(new DataIntegrityViolationException("Simulated DB write failure"));

        ScanWorkerService workerService = mock(ScanWorkerService.class);
        AuditService auditService = mock(AuditService.class);

        PlatformTransactionManager noOpTxManager = new PlatformTransactionManager() {
            @Override
            public TransactionStatus getTransaction(TransactionDefinition definition) {
                return new SimpleTransactionStatus();
            }

            @Override
            public void commit(TransactionStatus status) {
            }

            @Override
            public void rollback(TransactionStatus status) {
            }
        };

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                validator,
                storage,
                settingsService,
                jobRepo,
                stateService,
                workerService,
                auditService,
                props,
                new SimpleMeterRegistry(),
                new TransactionTemplate(noOpTxManager)
        );

        MockMultipartFile file = new MockMultipartFile(
                "file",
                "document.txt",
                "text/plain",
                "valid content".getBytes(StandardCharsets.UTF_8)
        );

        assertThatThrownBy(() -> orchestrator.acceptUpload(file, UUID.randomUUID()))
                .isInstanceOf(DataIntegrityViolationException.class);

        try (Stream<Path> remaining = Files.list(tempDir)) {
            List<Path> list = remaining.toList();
            assertThat(list).isEmpty();
        }
    }
}
