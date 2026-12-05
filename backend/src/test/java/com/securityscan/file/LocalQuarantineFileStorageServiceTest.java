package com.securityscan.file;

import com.securityscan.common.BadRequestException;
import com.securityscan.common.PayloadTooLargeException;
import com.securityscan.config.AppProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LocalQuarantineFileStorageServiceTest {

    @TempDir
    Path tempDir;

    private LocalQuarantineFileStorageService storageService;

    @BeforeEach
    void setUp() {
        AppProperties props = new AppProperties();
        props.setQuarantineDir(tempDir.toString());
        storageService = new LocalQuarantineFileStorageService(props);
        storageService.initRoot();
    }

    @Test
    void storeComputesDeterministicSha256AndStoresOpaqueUuidFile() throws Exception {
        byte[] content = "hello securescan".getBytes(StandardCharsets.UTF_8);
        FileStorageService.StoredFile first = storageService.store(new ByteArrayInputStream(content), 1024);
        FileStorageService.StoredFile second = storageService.store(new ByteArrayInputStream(content), 1024);

        String expectedSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        assertThat(first.sha256())
                .isEqualTo(second.sha256())
                .hasSize(64)
                .isEqualTo(expectedSha);
        assertThat(first.storageKey()).isNotEqualTo(second.storageKey());
        assertThat(first.path().getParent().normalize()).isEqualTo(tempDir.toAbsolutePath().normalize());
        assertThat(Files.readAllBytes(first.path())).isEqualTo(content);
    }

    @Test
    void storeRejectsEmptyStreamAndLeavesNoFiles() throws Exception {
        assertThatThrownBy(() -> storageService.store(new ByteArrayInputStream(new byte[0]), 1024))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("Empty");

        try (Stream<Path> files = Files.list(tempDir)) {
            assertThat(files).isEmpty();
        }
    }

    @Test
    void storeRejectsOversizedStreamAndCleansUpTempFile() throws Exception {
        byte[] payload = new byte[2048];
        assertThatThrownBy(() -> storageService.store(new ByteArrayInputStream(payload), 1024))
                .isInstanceOf(PayloadTooLargeException.class);

        try (Stream<Path> files = Files.list(tempDir)) {
            assertThat(files).isEmpty();
        }
    }

    @Test
    void resolveRejectsPathTraversalKeys() {
        assertThatThrownBy(() -> storageService.resolveForScan("../../etc/passwd"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> storageService.open("not-a-uuid"))
                .isInstanceOf(BadRequestException.class);
    }
}
