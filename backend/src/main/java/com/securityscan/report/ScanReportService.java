package com.securityscan.report;

import com.securityscan.common.AuditService;
import com.securityscan.common.ForbiddenException;
import com.securityscan.common.NotFoundException;
import com.securityscan.file.ScannedFile;
import com.securityscan.scan.ScanEventBroadcaster;
import com.securityscan.scan.ScanJob;
import com.securityscan.scan.ScanJobRepository;
import com.securityscan.scan.ScanResult;
import com.securityscan.scan.ScanResultRepository;
import com.securityscan.scan.ScanStatus;
import com.securityscan.security.AuthenticatedUser;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class ScanReportService {

    public static final String CLEAN_DISCLAIMER =
            "No known threat was detected by this engine; this is not a guarantee of safety.";
    public static final String THREAT_DISCLAIMER =
            "Known malware signature detected by this engine. Quarantined file is isolated and never served.";
    public static final String ERROR_DISCLAIMER =
            "The antivirus engine could not complete this scan. Do not treat this file as clean.";
    public static final String PENDING_DISCLAIMER =
            "Scan is still in progress; do not treat this file as clean until a terminal verdict is recorded.";

    private final ScanJobRepository jobRepository;
    private final ScanResultRepository resultRepository;
    private final ScanEventBroadcaster broadcaster;
    private final AuditService auditService;

    public ScanReportService(
            ScanJobRepository jobRepository,
            ScanResultRepository resultRepository,
            ScanEventBroadcaster broadcaster,
            AuditService auditService) {
        this.jobRepository = jobRepository;
        this.resultRepository = resultRepository;
        this.broadcaster = broadcaster;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public ScanDetailResponse getScanDetail(UUID scanId, AuthenticatedUser user) {
        ScanJob job = findAuthorizedJob(scanId, user);
        ScanResult result = resultRepository.findByJobId(scanId).orElse(null);
        return toDetailResponse(job, result);
    }

    @Transactional
    public ScanDetailResponse getDownloadableReport(UUID scanId, AuthenticatedUser user) {
        ScanDetailResponse detail = getScanDetail(scanId, user);
        auditService.record(user.userId(), "SCAN_REPORT_DOWNLOADED", scanId, Map.of());
        return detail;
    }

    @Transactional(readOnly = true)
    public SseEmitter subscribeScanEvents(UUID scanId, AuthenticatedUser user) {
        ScanJob job = findAuthorizedJob(scanId, user);
        return broadcaster.subscribe(scanId, job.getStatus());
    }

    @Transactional(readOnly = true)
    public PagedResponse<ScanDetailResponse> listUserScans(
            AuthenticatedUser user, ScanStatus status, String search, int page, int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(100, Math.max(1, size));
        String cleanSearch = (search == null || search.isBlank()) ? null : search.trim();
        PageRequest pageable = PageRequest.of(safePage, safeSize);

        Page<ScanJob> jobPage;
        if (status != null && cleanSearch != null) {
            jobPage = jobRepository.findByOwnerAndStatusAndSearch(
                    user.userId(), status, "%" + cleanSearch.toLowerCase(Locale.ROOT) + "%", pageable);
        } else if (status != null) {
            jobPage = jobRepository.findByOwnerAndStatus(user.userId(), status, pageable);
        } else if (cleanSearch != null) {
            jobPage = jobRepository.findByOwnerAndSearch(
                    user.userId(), "%" + cleanSearch.toLowerCase(Locale.ROOT) + "%", pageable);
        } else {
            jobPage = jobRepository.findByOwner(user.userId(), pageable);
        }
        List<UUID> jobIds = jobPage.getContent().stream().map(ScanJob::getId).toList();
        Map<UUID, ScanResult> resultMap = jobIds.isEmpty()
                ? Map.of()
                : resultRepository.findByJobIdIn(jobIds).stream()
                        .collect(Collectors.toMap(r -> r.getJob().getId(), Function.identity()));

        List<ScanDetailResponse> items = jobPage.getContent().stream()
                .map(job -> toDetailResponse(job, resultMap.get(job.getId())))
                .toList();

        return new PagedResponse<>(
                items,
                jobPage.getNumber(),
                jobPage.getSize(),
                jobPage.getTotalElements(),
                jobPage.getTotalPages()
        );
    }

    @Transactional(readOnly = true)
    public ScanSummaryResponse getUserSummary(AuthenticatedUser user) {
        return aggregateCounts(jobRepository.countGroupedByStatusForOwner(user.userId()));
    }

    @Transactional(readOnly = true)
    public ScanSummaryResponse getGlobalSummary() {
        return aggregateCounts(jobRepository.countGroupedByStatusAll());
    }

    public ScanDetailResponse toDetailResponse(ScanJob job, ScanResult result) {
        ScannedFile file = job.getFile();
        String disclaimer = switch (job.getStatus()) {
            case CLEAN_BY_ENGINE -> CLEAN_DISCLAIMER;
            case THREAT_DETECTED -> THREAT_DISCLAIMER;
            case SCAN_ERROR, REJECTED -> ERROR_DISCLAIMER;
            case QUEUED, SCANNING -> PENDING_DISCLAIMER;
        };

        return new ScanDetailResponse(
                job.getId(),
                file.getId(),
                file.getOriginalName(),
                file.getSizeBytes(),
                file.getSha256(),
                file.getDetectedContentType(),
                job.getStatus().name(),
                result != null ? result.getVerdict().name() : null,
                result != null ? result.getThreatName() : null,
                result != null ? result.getEngineName() : null,
                result != null ? result.getEngineVersion() : null,
                result != null ? result.getSignatureVersion() : null,
                job.getErrorCode(),
                job.getErrorMessage(),
                job.getAttemptCount(),
                job.getCreatedAt(),
                job.getStartedAt(),
                result != null ? result.getScannedAt() : job.getCompletedAt(),
                file.getExpiresAt(),
                result != null ? result.getDurationMs() : null,
                disclaimer
        );
    }

    private ScanSummaryResponse aggregateCounts(List<ScanJobRepository.StatusCount> rows) {
        Map<ScanStatus, Long> counts = new EnumMap<>(ScanStatus.class);
        for (ScanStatus s : ScanStatus.values()) {
            counts.put(s, 0L);
        }
        for (ScanJobRepository.StatusCount row : rows) {
            counts.put(row.getStatus(), row.getCount());
        }
        long clean = counts.get(ScanStatus.CLEAN_BY_ENGINE);
        long threat = counts.get(ScanStatus.THREAT_DETECTED);
        long error = counts.get(ScanStatus.SCAN_ERROR);
        long inProgress = counts.get(ScanStatus.QUEUED) + counts.get(ScanStatus.SCANNING);
        long rejected = counts.get(ScanStatus.REJECTED);
        long total = clean + threat + error + inProgress + rejected;
        return new ScanSummaryResponse(total, clean, threat, error, inProgress, rejected);
    }

    private ScanJob findAuthorizedJob(UUID scanId, AuthenticatedUser user) {
        ScanJob job = jobRepository.findByIdWithFile(scanId)
                .orElseThrow(() -> new NotFoundException("SCAN_NOT_FOUND", "Scan job not found"));
        if (!user.isAdmin() && !job.getFile().getOwnerId().equals(user.userId())) {
            throw new ForbiddenException("FORBIDDEN", "You do not have access to this scan");
        }
        return job;
    }
}
