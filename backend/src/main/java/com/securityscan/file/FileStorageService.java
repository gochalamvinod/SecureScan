package com.securityscan.file;

import java.io.InputStream;
import java.nio.file.Path;

public interface FileStorageService {

    StoredFile store(InputStream input, long maxBytes);

    InputStream open(String storageKey);

    Path resolveForScan(String storageKey);

    void delete(String storageKey);

    StorageHealth checkHealth();

    record StoredFile(String storageKey, long sizeBytes, String sha256, Path path) {}

    record StorageHealth(boolean healthy, long usableSpaceBytes, String message) {}
}
