package com.securityscan.report;

import com.securityscan.scan.ScanStatus;
import com.securityscan.security.AuthenticatedUser;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/scans")
public class ScanController {

    private final ScanReportService reportService;

    public ScanController(ScanReportService reportService) {
        this.reportService = reportService;
    }

    @GetMapping
    public PagedResponse<ScanDetailResponse> listScans(
            @AuthenticationPrincipal AuthenticatedUser user,
            @RequestParam(required = false) ScanStatus status,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return reportService.listUserScans(user, status, search, page, size);
    }

    @GetMapping("/summary")
    public ScanSummaryResponse getSummary(@AuthenticationPrincipal AuthenticatedUser user) {
        return reportService.getUserSummary(user);
    }

    @GetMapping("/{scanId}")
    public ScanDetailResponse getScan(
            @PathVariable UUID scanId,
            @AuthenticationPrincipal AuthenticatedUser user) {
        return reportService.getScanDetail(scanId, user);
    }

    @GetMapping("/{scanId}/report")
    public ResponseEntity<ScanDetailResponse> downloadReport(
            @PathVariable UUID scanId,
            @AuthenticationPrincipal AuthenticatedUser user) {
        ScanDetailResponse report = reportService.getDownloadableReport(scanId, user);
        ContentDisposition disposition = ContentDisposition.attachment()
                .filename("securescan-report-" + scanId + ".json")
                .build();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(report);
    }

    @GetMapping(path = "/{scanId}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter streamEvents(
            @PathVariable UUID scanId,
            @AuthenticationPrincipal AuthenticatedUser user) {
        return reportService.subscribeScanEvents(scanId, user);
    }
}
