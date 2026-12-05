package com.securityscan.scan;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ScanResultRepository extends JpaRepository<ScanResult, UUID> {
    Optional<ScanResult> findByJobId(UUID jobId);
    List<ScanResult> findByJobIdIn(List<UUID> jobIds);
    void deleteByJobId(UUID jobId);

    @Modifying
    @Query("DELETE FROM ScanResult r WHERE r.job.id IN (SELECT j.id FROM ScanJob j WHERE j.file.id = :fileId)")
    void deleteAllByFileId(@Param("fileId") UUID fileId);
}
