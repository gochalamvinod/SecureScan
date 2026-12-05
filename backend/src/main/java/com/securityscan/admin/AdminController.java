package com.securityscan.admin;

import com.securityscan.common.AuditEvent;
import com.securityscan.common.AuditEventRepository;
import com.securityscan.common.BadRequestException;
import com.securityscan.common.NotFoundException;
import com.securityscan.config.AppProperties;
import com.securityscan.file.FileUploadResponse;
import com.securityscan.report.PagedResponse;
import com.securityscan.report.ScanDetailResponse;
import com.securityscan.report.ScanReportService;
import com.securityscan.retention.RetentionService;
import com.securityscan.retention.SystemSettings;
import com.securityscan.retention.SystemSettingsService;
import com.securityscan.scan.ScanJob;
import com.securityscan.scan.ScanJobRepository;
import com.securityscan.scan.ScanJobStateService;
import com.securityscan.scan.ScanResult;
import com.securityscan.scan.ScanResultRepository;
import com.securityscan.scan.ScanStatus;
import com.securityscan.scan.ScanWorkerService;
import com.securityscan.security.AuthenticatedUser;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    private final AdminHealthService healthService;
    private final ScanJobRepository jobRepository;
    private final ScanResultRepository resultRepository;
    private final ScanJobStateService jobStateService;
    private final ScanWorkerService workerService;
    private final ScanReportService reportService;
    private final SystemSettingsService settingsService;
    private final RetentionService retentionService;
    private final AuditEventRepository auditEventRepository;
    private final AppProperties properties;

    public AdminController(
            AdminHealthService healthService,
            ScanJobRepository jobRepository,
            ScanResultRepository resultRepository,
            ScanJobStateService jobStateService,
            ScanWorkerService workerService,
            ScanReportService reportService,
            SystemSettingsService settingsService,
            RetentionService retentionService,
            AuditEventRepository auditEventRepository,
            AppProperties properties) {
        this.healthService = healthService;
        this.jobRepository = jobRepository;
        this.resultRepository = resultRepository;
        this.jobStateService = jobStateService;
        this.workerService = workerService;
        this.reportService = reportService;
        this.settingsService = settingsService;
        this.retentionService = retentionService;
        this.auditEventRepository = auditEventRepository;
        this.properties = properties;
    }

    @GetMapping("/health")
    public AdminHealthResponse getHealth() {
        return healthService.inspectHealth();
    }

    @GetMapping("/scans/failed")
    public PagedResponse<ScanDetailResponse> listFailedScans(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(100, Math.max(1, size));
        Page<ScanJob> jobs = jobRepository.findByStatusWithFile(
                ScanStatus.SCAN_ERROR, PageRequest.of(safePage, safeSize));
        List<UUID> jobIds = jobs.getContent().stream().map(ScanJob::getId).toList();
        Map<UUID, ScanResult> resultMap = jobIds.isEmpty()
                ? Map.of()
                : resultRepository.findByJobIdIn(jobIds).stream()
                        .collect(Collectors.toMap(r -> r.getJob().getId(), Function.identity()));

        List<ScanDetailResponse> items = jobs.getContent().stream()
                .map(j -> reportService.toDetailResponse(j, resultMap.get(j.getId())))
                .toList();
        return new PagedResponse<>(
                items, jobs.getNumber(), jobs.getSize(), jobs.getTotalElements(), jobs.getTotalPages());
    }

    @PostMapping("/scans/{scanId}/retry")
    public ResponseEntity<FileUploadResponse> retryScan(
            @PathVariable UUID scanId,
            @AuthenticationPrincipal AuthenticatedUser admin) {
        ScanJob job = jobRepository.findByIdWithFile(scanId)
                .orElseThrow(() -> new NotFoundException("SCAN_NOT_FOUND", "Scan job not found"));
        if (job.getStatus() != ScanStatus.SCAN_ERROR) {
            throw new BadRequestException("RETRY_NOT_ALLOWED",
                    "Only jobs in SCAN_ERROR state can be retried");
        }
        jobStateService.adminRequeueFailedJob(scanId, admin.userId());
        workerService.dispatch(scanId);
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(new FileUploadResponse(
                job.getFile().getId(),
                scanId,
                ScanStatus.QUEUED.name(),
                "Scan re-queued by administrator"
        ));
    }

    @GetMapping("/settings")
    public AdminSettingsResponse getSettings() {
        SystemSettings settings = settingsService.getCurrentSettings();
        return toSettingsResponse(settings);
    }

    @PutMapping("/settings")
    public AdminSettingsResponse updateSettings(
            @Valid @RequestBody AdminSettingsRequest request,
            @AuthenticationPrincipal AuthenticatedUser admin) {
        SystemSettings updated = settingsService.updateSettings(
                request.maxFileSizeBytes(), request.retentionDays(), admin.userId());
        return toSettingsResponse(updated);
    }

    @PostMapping("/retention/run")
    public Map<String, Object> runRetentionCleanup(@AuthenticationPrincipal AuthenticatedUser admin) {
        int deleted = retentionService.purgeExpiredFiles(admin.userId());
        return Map.of("deletedFiles", deleted);
    }

    @GetMapping("/audit-events")
    public PagedResponse<AuditEventResponse> listAuditEvents(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(100, Math.max(1, size));
        Page<AuditEvent> events = auditEventRepository.findAllByOrderByCreatedAtDesc(
                PageRequest.of(safePage, safeSize));
        List<AuditEventResponse> items = events.getContent().stream()
                .map(ev -> new AuditEventResponse(
                        ev.getId(),
                        ev.getActorId(),
                        ev.getEventType(),
                        ev.getResourceId(),
                        ev.getCreatedAt(),
                        ev.getDetails()
                ))
                .toList();
        return new PagedResponse<>(
                items, events.getNumber(), events.getSize(), events.getTotalElements(), events.getTotalPages());
    }

    private AdminSettingsResponse toSettingsResponse(SystemSettings settings) {
        return new AdminSettingsResponse(
                settings.getMaxFileSizeBytes(),
                properties.getMaxHardFileSizeBytes(),
                settings.getRetentionDays(),
                settings.getUpdatedAt(),
                settings.getUpdatedBy()
        );
    }
}
