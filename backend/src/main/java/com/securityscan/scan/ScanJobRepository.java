package com.securityscan.scan;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ScanJobRepository extends JpaRepository<ScanJob, UUID> {

    @Query("SELECT j FROM ScanJob j JOIN FETCH j.file f WHERE j.id = :scanId")
    Optional<ScanJob> findByIdWithFile(@Param("scanId") UUID scanId);

    @Query(value = """
            SELECT j FROM ScanJob j JOIN FETCH j.file f
            WHERE f.ownerId = :ownerId
            ORDER BY j.createdAt DESC
            """,
            countQuery = """
            SELECT COUNT(j) FROM ScanJob j JOIN j.file f
            WHERE f.ownerId = :ownerId
            """)
    Page<ScanJob> findByOwner(@Param("ownerId") UUID ownerId, Pageable pageable);

    @Query(value = """
            SELECT j FROM ScanJob j JOIN FETCH j.file f
            WHERE f.ownerId = :ownerId AND j.status = :status
            ORDER BY j.createdAt DESC
            """,
            countQuery = """
            SELECT COUNT(j) FROM ScanJob j JOIN j.file f
            WHERE f.ownerId = :ownerId AND j.status = :status
            """)
    Page<ScanJob> findByOwnerAndStatus(
            @Param("ownerId") UUID ownerId,
            @Param("status") ScanStatus status,
            Pageable pageable);

    @Query(value = """
            SELECT j FROM ScanJob j JOIN FETCH j.file f
            WHERE f.ownerId = :ownerId
              AND (LOWER(f.originalName) LIKE :pattern OR LOWER(f.sha256) LIKE :pattern)
            ORDER BY j.createdAt DESC
            """,
            countQuery = """
            SELECT COUNT(j) FROM ScanJob j JOIN j.file f
            WHERE f.ownerId = :ownerId
              AND (LOWER(f.originalName) LIKE :pattern OR LOWER(f.sha256) LIKE :pattern)
            """)
    Page<ScanJob> findByOwnerAndSearch(
            @Param("ownerId") UUID ownerId,
            @Param("pattern") String pattern,
            Pageable pageable);

    @Query(value = """
            SELECT j FROM ScanJob j JOIN FETCH j.file f
            WHERE f.ownerId = :ownerId
              AND j.status = :status
              AND (LOWER(f.originalName) LIKE :pattern OR LOWER(f.sha256) LIKE :pattern)
            ORDER BY j.createdAt DESC
            """,
            countQuery = """
            SELECT COUNT(j) FROM ScanJob j JOIN j.file f
            WHERE f.ownerId = :ownerId
              AND j.status = :status
              AND (LOWER(f.originalName) LIKE :pattern OR LOWER(f.sha256) LIKE :pattern)
            """)
    Page<ScanJob> findByOwnerAndStatusAndSearch(
            @Param("ownerId") UUID ownerId,
            @Param("status") ScanStatus status,
            @Param("pattern") String pattern,
            Pageable pageable);

    @Query("""
            SELECT COUNT(j) FROM ScanJob j
            WHERE j.file.ownerId = :ownerId AND j.status IN :statuses
            """)
    long countByOwnerIdAndStatusIn(
            @Param("ownerId") UUID ownerId,
            @Param("statuses") Collection<ScanStatus> statuses);

    @Query("""
            SELECT j.status AS status, COUNT(j) AS count
            FROM ScanJob j
            WHERE j.file.ownerId = :ownerId
            GROUP BY j.status
            """)
    List<StatusCount> countGroupedByStatusForOwner(@Param("ownerId") UUID ownerId);

    @Query("""
            SELECT j.status AS status, COUNT(j) AS count
            FROM ScanJob j
            GROUP BY j.status
            """)
    List<StatusCount> countGroupedByStatusAll();

    @Query(value = "SELECT j FROM ScanJob j JOIN FETCH j.file f WHERE j.status = :status ORDER BY j.createdAt DESC",
            countQuery = "SELECT COUNT(j) FROM ScanJob j WHERE j.status = :status")
    Page<ScanJob> findByStatusWithFile(@Param("status") ScanStatus status, Pageable pageable);

    List<ScanJob> findTop50ByStatusAndCreatedAtBeforeOrderByCreatedAtAsc(ScanStatus status, Instant cutoff);

    long countByStatus(ScanStatus status);

    @Modifying
    @Query("""
            UPDATE ScanJob j
            SET j.status = :scanning,
                j.startedAt = :startedAt,
                j.attemptCount = j.attemptCount + 1,
                j.errorCode = NULL,
                j.errorMessage = NULL
            WHERE j.id = :jobId AND j.status = :queued
            """)
    int claimJobAtomically(
            @Param("jobId") UUID jobId,
            @Param("queued") ScanStatus queued,
            @Param("scanning") ScanStatus scanning,
            @Param("startedAt") Instant startedAt);

    @Modifying
    @Query("DELETE FROM ScanJob j WHERE j.file.id = :fileId")
    void deleteAllByFileId(@Param("fileId") UUID fileId);

    interface StatusCount {
        ScanStatus getStatus();
        long getCount();
    }
}
