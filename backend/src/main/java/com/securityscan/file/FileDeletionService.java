package com.securityscan.file;

import com.securityscan.scan.ScanJobRepository;
import com.securityscan.scan.ScanResultRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class FileDeletionService {

    private final ScanResultRepository resultRepository;
    private final ScanJobRepository jobRepository;
    private final ScannedFileRepository fileRepository;
    private final FileStorageService storageService;

    public FileDeletionService(
            ScanResultRepository resultRepository,
            ScanJobRepository jobRepository,
            ScannedFileRepository fileRepository,
            FileStorageService storageService) {
        this.resultRepository = resultRepository;
        this.jobRepository = jobRepository;
        this.fileRepository = fileRepository;
        this.storageService = storageService;
    }

    @Transactional
    public void deleteFileAndRelatedData(ScannedFile file) {
        String storageKey = file.getStorageKey();
        resultRepository.deleteAllByFileId(file.getId());
        jobRepository.deleteAllByFileId(file.getId());
        fileRepository.delete(file);
        fileRepository.flush();
        storageService.delete(storageKey);
    }
}
