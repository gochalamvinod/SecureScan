package com.securityscan.file;

import com.securityscan.common.AuditService;
import com.securityscan.common.ForbiddenException;
import com.securityscan.common.NotFoundException;
import com.securityscan.scan.ScanOrchestrator;
import com.securityscan.security.AuthenticatedUser;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/files")
public class FileController {

    private final ScanOrchestrator scanOrchestrator;
    private final ScannedFileRepository fileRepository;
    private final FileDeletionService fileDeletionService;
    private final AuditService auditService;

    public FileController(
            ScanOrchestrator scanOrchestrator,
            ScannedFileRepository fileRepository,
            FileDeletionService fileDeletionService,
            AuditService auditService) {
        this.scanOrchestrator = scanOrchestrator;
        this.fileRepository = fileRepository;
        this.fileDeletionService = fileDeletionService;
        this.auditService = auditService;
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<FileUploadResponse> uploadFile(
            @RequestPart("file") MultipartFile file,
            @AuthenticationPrincipal AuthenticatedUser user) {
        FileUploadResponse response = scanOrchestrator.acceptUpload(file, user.userId());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(response);
    }

    @GetMapping("/{fileId}")
    @Transactional(readOnly = true)
    public FileMetadataResponse getFileMetadata(
            @PathVariable UUID fileId,
            @AuthenticationPrincipal AuthenticatedUser user) {
        ScannedFile file = findAuthorizedFile(fileId, user);
        return new FileMetadataResponse(
                file.getId(),
                file.getOwnerId(),
                file.getOriginalName(),
                file.getSizeBytes(),
                file.getSha256(),
                file.getDetectedContentType(),
                file.isDeletedFromStorage(),
                file.getCreatedAt(),
                file.getExpiresAt(),
                file.getDeletedAt()
        );
    }

    @DeleteMapping("/{fileId}")
    @Transactional
    public ResponseEntity<Void> deleteFile(
            @PathVariable UUID fileId,
            @AuthenticationPrincipal AuthenticatedUser user) {
        ScannedFile file = findAuthorizedFile(fileId, user);
        UUID ownerId = file.getOwnerId();
        fileDeletionService.deleteFileAndRelatedData(file);

        auditService.record(user.userId(), "FILE_DELETED", fileId, Map.of(
                "ownerId", ownerId.toString()
        ));
        return ResponseEntity.noContent().build();
    }

    private ScannedFile findAuthorizedFile(UUID fileId, AuthenticatedUser user) {
        ScannedFile file = fileRepository.findById(fileId)
                .orElseThrow(() -> new NotFoundException("FILE_NOT_FOUND", "File not found"));
        if (!user.isAdmin() && !file.getOwnerId().equals(user.userId())) {
            throw new ForbiddenException("FORBIDDEN", "You do not have access to this file");
        }
        return file;
    }
}
