package com.securityscan.file;

import com.securityscan.common.ApiException;
import com.securityscan.common.BadRequestException;
import com.securityscan.common.PayloadTooLargeException;
import com.securityscan.config.AppProperties;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.FileStore;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

@Service
public class LocalQuarantineFileStorageService implements FileStorageService {

    private static final Logger log = LoggerFactory.getLogger(LocalQuarantineFileStorageService.class);
    private static final Pattern SAFE_STORAGE_KEY = Pattern.compile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$");
    private static final int BUFFER_SIZE = 8192;

    private final Path quarantineRoot;

    public LocalQuarantineFileStorageService(AppProperties properties) {
        this.quarantineRoot = Paths.get(properties.getQuarantineDir()).toAbsolutePath().normalize();
    }

    @PostConstruct
    void initRoot() {
        try {
            Files.createDirectories(quarantineRoot);
            if (supportsPosixPermissions()) {
                Files.setPosixFilePermissions(quarantineRoot, EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE,
                        PosixFilePermission.OWNER_EXECUTE
                ));
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to initialize quarantine directory", ex);
        }
    }

    @Override
    public StoredFile store(InputStream input, long maxBytes) {
        String storageKey = UUID.randomUUID().toString();
        Path target = resolveSafePath(storageKey);
        Path tempFile = null;

        try {
            Files.createDirectories(quarantineRoot);
            tempFile = Files.createTempFile(quarantineRoot, "ingest-", ".part");
            restrictFilePermissions(tempFile);

            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[BUFFER_SIZE];
            long totalBytes = 0;

            try (OutputStream out = Files.newOutputStream(tempFile)) {
                int read;
                while ((read = input.read(buffer)) != -1) {
                    totalBytes += read;
                    if (totalBytes > maxBytes) {
                        throw new PayloadTooLargeException(
                                "FILE_TOO_LARGE",
                                "File size not supported: exceeds the configured maximum limit of " + maxBytes + " bytes"
                        );
                    }
                    digest.update(buffer, 0, read);
                    out.write(buffer, 0, read);
                }
            }

            if (totalBytes == 0) {
                throw new BadRequestException("EMPTY_FILE", "Empty files are not accepted");
            }

            String sha256 = HexFormat.of().formatHex(digest.digest());
            moveAtomically(tempFile, target);
            restrictFilePermissions(target);
            tempFile = null;

            return new StoredFile(storageKey, totalBytes, sha256, target);
        } catch (ApiException ex) {
            throw ex;
        } catch (IOException | NoSuchAlgorithmException ex) {
            log.error("Failed to store uploaded file in quarantine", ex);
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "STORAGE_ERROR",
                    "Failed to persist uploaded file safely", ex);
        } finally {
            if (tempFile != null) {
                deleteQuietly(tempFile);
            }
        }
    }

    @Override
    public InputStream open(String storageKey) {
        Path path = resolveSafePath(storageKey);
        try {
            return Files.newInputStream(path);
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "STORAGE_READ_ERROR",
                    "Unable to open quarantined file", ex);
        }
    }

    @Override
    public Path resolveForScan(String storageKey) {
        Path path = resolveSafePath(storageKey);
        if (!Files.exists(path) || !Files.isRegularFile(path)) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "QUARANTINE_FILE_MISSING",
                    "Quarantined file is missing from storage");
        }
        return path;
    }

    @Override
    public void delete(String storageKey) {
        if (storageKey == null || !SAFE_STORAGE_KEY.matcher(storageKey).matches()) {
            return;
        }
        Path path = resolveSafePath(storageKey);
        deleteQuietly(path);
    }

    @Override
    public StorageHealth checkHealth() {
        try {
            Files.createDirectories(quarantineRoot);
            if (!Files.isWritable(quarantineRoot)) {
                return new StorageHealth(false, 0L, "Quarantine directory is not writable");
            }
            FileStore store = Files.getFileStore(quarantineRoot);
            long usable = store.getUsableSpace();
            return new StorageHealth(true, usable, "Quarantine storage accessible");
        } catch (IOException ex) {
            return new StorageHealth(false, 0L, "Quarantine storage check failed: " + ex.getMessage());
        }
    }

    private Path resolveSafePath(String storageKey) {
        if (storageKey == null || !SAFE_STORAGE_KEY.matcher(storageKey).matches()) {
            throw new BadRequestException("INVALID_STORAGE_KEY", "Invalid storage key");
        }
        Path resolved = quarantineRoot.resolve(storageKey).normalize();
        if (!resolved.startsWith(quarantineRoot)) {
            throw new BadRequestException("INVALID_STORAGE_PATH", "Resolved path escapes quarantine root");
        }
        return resolved;
    }

    private void moveAtomically(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException atomicUnsupported) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private void restrictFilePermissions(Path file) {
        if (supportsPosixPermissions()) {
            try {
                Set<PosixFilePermission> perms = EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE
                );
                Files.setPosixFilePermissions(file, perms);
            } catch (IOException ex) {
                log.debug("Could not apply POSIX permissions to {}", file.getFileName(), ex);
            }
        }
    }

    private boolean supportsPosixPermissions() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    private void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ex) {
            log.warn("Failed to delete quarantine file {}", path.getFileName(), ex);
        }
    }
}
