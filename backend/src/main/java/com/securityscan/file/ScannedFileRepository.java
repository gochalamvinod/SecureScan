package com.securityscan.file;

import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface ScannedFileRepository extends JpaRepository<ScannedFile, UUID> {
    List<ScannedFile> findByExpiresAtBeforeAndDeletedFromStorageFalse(Instant now);
}
