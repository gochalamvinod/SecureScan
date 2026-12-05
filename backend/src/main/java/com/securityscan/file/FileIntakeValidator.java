package com.securityscan.file;

import com.securityscan.common.ApiException;
import com.securityscan.common.BadRequestException;
import com.securityscan.common.PayloadTooLargeException;
import com.securityscan.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipInputStream;

@Component
public class FileIntakeValidator {

    private static final Logger log = LoggerFactory.getLogger(FileIntakeValidator.class);

    private static final Set<String> DANGEROUS_EXTENSIONS = Set.of(
            "exe", "dll", "bat", "cmd", "com", "msi", "msp", "ps1", "psm1",
            "sh", "bash", "zsh", "vbs", "vbe", "js", "jse", "wsf", "wsh",
            "scr", "pif", "jar", "hta", "cpl", "reg", "elf", "so", "dylib",
            "app", "dmg", "pkg", "deb", "rpm", "php", "jsp", "jspx", "asp", "aspx", "html", "htm", "svg"
    );

    private static final Set<String> TEXT_EXTENSIONS = Set.of("txt", "csv", "json", "xml", "md", "log");
    private static final Set<String> ZIP_BASED_EXTENSIONS = Set.of("zip", "docx", "xlsx", "pptx");

    private final AppProperties properties;

    public FileIntakeValidator(AppProperties properties) {
        this.properties = properties;
    }

    public ValidationMetadata validateFilenameAndMetadata(String rawFilename, String claimedContentType) {
        String sanitized = sanitizeFilename(rawFilename);
        String lowerName = sanitized.toLowerCase(Locale.ROOT);
        int lastDot = lowerName.lastIndexOf('.');
        if (lastDot <= 0 || lastDot == lowerName.length() - 1) {
            throw new BadRequestException("DISALLOWED_FILE_TYPE",
                    "File must have an allowed non-empty extension");
        }

        // Detect suspicious double-extension spoofing such as payload.exe.pdf or doc.pdf.exe
        String[] segments = lowerName.split("\\.");
        if (segments.length > 2) {
            for (int i = 1; i < segments.length; i++) {
                if (DANGEROUS_EXTENSIONS.contains(segments[i])) {
                    throw new BadRequestException("DOUBLE_EXTENSION_REJECTED",
                            "Suspicious multi-extension filename rejected");
                }
            }
        }

        String extension = lowerName.substring(lastDot + 1);
        Set<String> allowed = new HashSet<>();
        for (String ext : properties.getUpload().getAllowedExtensions()) {
            allowed.add(ext.trim().toLowerCase(Locale.ROOT));
        }

        if (!allowed.contains(extension) || DANGEROUS_EXTENSIONS.contains(extension)) {
            throw new BadRequestException("DISALLOWED_FILE_TYPE",
                    "File extension '." + extension + "' is not allowed");
        }

        if (claimedContentType != null && !claimedContentType.isBlank()) {
            String normalizedMime = claimedContentType.split(";")[0].trim().toLowerCase(Locale.ROOT);
            if (isContradictoryMime(extension, normalizedMime)) {
                throw new BadRequestException("CONTENT_TYPE_MISMATCH",
                        "Declared MIME type '" + normalizedMime + "' does not match extension '." + extension + "'");
            }
        }

        return new ValidationMetadata(sanitized, extension);
    }

    public String inspectStoredContent(Path quarantinedFile, String extension, long fileSizeBytes) {
        try {
            byte[] header = readHeader(quarantinedFile, 8192);
            if (hasExecutableMagic(header)) {
                throw new BadRequestException("EXECUTABLE_CONTENT_REJECTED",
                        "Executable binary signature detected and rejected");
            }

            String detectedType = detectContentTypeFromMagic(header, extension);
            validateMagicMatchesExtension(header, extension);

            if ("zip".equals(extension)) {
                inspectZipSafely(quarantinedFile, fileSizeBytes);
            } else if (ZIP_BASED_EXTENSIONS.contains(extension)) {
                inspectZipStructureBounds(quarantinedFile, fileSizeBytes);
            }

            return detectedType;
        } catch (ApiException ex) {
            throw ex;
        } catch (IOException ex) {
            log.warn("Failed to inspect quarantined file {}", quarantinedFile.getFileName(), ex);
            throw new BadRequestException("UNREADABLE_FILE", "Uploaded file could not be inspected");
        }
    }

    public String sanitizeFilename(String rawFilename) {
        if (rawFilename == null || rawFilename.isBlank()) {
            throw new BadRequestException("INVALID_FILENAME", "Filename is required");
        }
        if (rawFilename.indexOf('\0') >= 0) {
            throw new BadRequestException("INVALID_FILENAME", "Filename contains illegal null byte");
        }

        // Strip any path segments regardless of OS separator so traversal strings never survive.
        String stripped = rawFilename.replace('\\', '/');
        int slashIdx = stripped.lastIndexOf('/');
        if (slashIdx >= 0) {
            stripped = stripped.substring(slashIdx + 1);
        }

        StringBuilder clean = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char ch = stripped.charAt(i);
            if (!Character.isISOControl(ch)) {
                clean.append(ch);
            }
        }
        String result = clean.toString().trim();
        if (result.isEmpty() || ".".equals(result) || "..".equals(result)) {
            throw new BadRequestException("INVALID_FILENAME", "Filename is invalid after sanitization");
        }
        if (result.length() > 255) {
            int dot = result.lastIndexOf('.');
            if (dot > 0 && result.length() - dot <= 16) {
                String ext = result.substring(dot);
                result = result.substring(0, 255 - ext.length()) + ext;
            } else {
                result = result.substring(0, 255);
            }
        }
        return result;
    }

    private boolean isContradictoryMime(String ext, String mime) {
        if ("application/octet-stream".equals(mime)) {
            return false;
        }
        if (mime.contains("executable") || mime.contains("x-msdownload")
                || mime.contains("x-sh") || "text/html".equals(mime) || "image/svg+xml".equals(mime)) {
            return true;
        }
        return switch (ext) {
            case "pdf" -> !"application/pdf".equals(mime);
            case "png" -> !"image/png".equals(mime);
            case "jpg", "jpeg" -> !"image/jpeg".equals(mime);
            case "gif" -> !"image/gif".equals(mime);
            case "webp" -> !"image/webp".equals(mime);
            case "zip" -> !"application/zip".equals(mime) && !"application/x-zip-compressed".equals(mime);
            case "txt", "log", "md" -> !mime.startsWith("text/");
            case "csv" -> !"text/csv".equals(mime) && !"text/plain".equals(mime) && !"application/vnd.ms-excel".equals(mime);
            case "json" -> !"application/json".equals(mime) && !"text/plain".equals(mime);
            case "xml" -> !"application/xml".equals(mime) && !"text/xml".equals(mime) && !"text/plain".equals(mime);
            default -> false;
        };
    }

    private byte[] readHeader(Path file, int maxBytes) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return in.readNBytes(maxBytes);
        }
    }

    private boolean hasExecutableMagic(byte[] b) {
        if (b.length >= 2 && b[0] == 'M' && b[1] == 'Z') {
            return true; // Windows PE/MZ
        }
        if (b.length >= 4 && b[0] == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') {
            return true; // Linux ELF
        }
        if (b.length >= 4) {
            int magic = ((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16) | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF);
            if (magic == 0xFEEDFACE || magic == 0xFEEDFACF || magic == 0xCEFAEDFE
                    || magic == 0xCFFAEDFE || magic == 0xCAFEBABE) {
                return true; // Mach-O or Java class/fat binary
            }
        }
        return b.length >= 2 && b[0] == '#' && b[1] == '!';
    }

    private void validateMagicMatchesExtension(byte[] header, String ext) {
        switch (ext) {
            case "pdf" -> {
                if (!startsWithAscii(header, "%PDF-")) {
                    throw new BadRequestException("CONTENT_TYPE_MISMATCH", "File content is not a valid PDF header");
                }
            }
            case "png" -> {
                byte[] sig = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
                if (!startsWithBytes(header, sig)) {
                    throw new BadRequestException("CONTENT_TYPE_MISMATCH", "File content is not a valid PNG header");
                }
            }
            case "jpg", "jpeg" -> {
                byte[] sig = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF};
                if (!startsWithBytes(header, sig)) {
                    throw new BadRequestException("CONTENT_TYPE_MISMATCH", "File content is not a valid JPEG header");
                }
            }
            case "gif" -> {
                if (!startsWithAscii(header, "GIF87a") && !startsWithAscii(header, "GIF89a")) {
                    throw new BadRequestException("CONTENT_TYPE_MISMATCH", "File content is not a valid GIF header");
                }
            }
            case "webp" -> {
                if (!(header.length >= 12 && startsWithAscii(header, "RIFF")
                        && header[8] == 'W' && header[9] == 'E' && header[10] == 'B' && header[11] == 'P')) {
                    throw new BadRequestException("CONTENT_TYPE_MISMATCH", "File content is not a valid WEBP header");
                }
            }
            case "gz" -> {
                if (!(header.length >= 2 && (header[0] & 0xFF) == 0x1F && (header[1] & 0xFF) == 0x8B)) {
                    throw new BadRequestException("CONTENT_TYPE_MISMATCH", "File content is not a valid GZIP header");
                }
            }
            case "zip", "docx", "xlsx", "pptx" -> {
                if (!isZipSignature(header)) {
                    throw new BadRequestException("CONTENT_TYPE_MISMATCH", "File content is not a valid ZIP container");
                }
            }
            default -> {
                if (TEXT_EXTENSIONS.contains(ext) && containsDisallowedBinaryControlChars(header)) {
                    throw new BadRequestException("CONTENT_TYPE_MISMATCH",
                            "Binary content cannot be uploaded with text extension '." + ext + "'");
                }
            }
        }
    }

    private String detectContentTypeFromMagic(byte[] header, String ext) {
        if (startsWithAscii(header, "%PDF-")) {
            return "application/pdf";
        }
        if (startsWithBytes(header, new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A})) {
            return "image/png";
        }
        if (startsWithBytes(header, new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF})) {
            return "image/jpeg";
        }
        if (startsWithAscii(header, "GIF87a") || startsWithAscii(header, "GIF89a")) {
            return "image/gif";
        }
        if (header.length >= 12 && startsWithAscii(header, "RIFF")
                && header[8] == 'W' && header[9] == 'E' && header[10] == 'B' && header[11] == 'P') {
            return "image/webp";
        }
        if (header.length >= 2 && (header[0] & 0xFF) == 0x1F && (header[1] & 0xFF) == 0x8B) {
            return "application/gzip";
        }
        if (isZipSignature(header)) {
            return switch (ext) {
                case "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
                case "xlsx" -> "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
                case "pptx" -> "application/vnd.openxmlformats-officedocument.presentationml.presentation";
                default -> "application/zip";
            };
        }
        if (TEXT_EXTENSIONS.contains(ext)) {
            return switch (ext) {
                case "json" -> "application/json";
                case "xml" -> "application/xml";
                case "csv" -> "text/csv";
                case "md" -> "text/markdown";
                default -> "text/plain";
            };
        }
        return "application/octet-stream";
    }

    private void inspectZipSafely(Path zipPath, long compressedFileSize) {
        inspectZipStructureBounds(zipPath, compressedFileSize);
    }

    private void inspectZipStructureBounds(Path zipPath, long compressedFileSize) {
        int maxEntries = properties.getUpload().getArchiveMaxEntries();
        long maxUncompressed = properties.getUpload().getArchiveMaxUncompressedBytes();
        int maxRatio = properties.getUpload().getArchiveMaxCompressionRatio();

        int entries = 0;
        long totalUncompressed = 0;
        long totalDeclaredSize = 0;
        byte[] discardBuffer = new byte[8192];

        try (ZipInputStream zis = new ZipInputStream(new BufferedInputStream(Files.newInputStream(zipPath)))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                entries++;
                if (entries > maxEntries) {
                    throw new BadRequestException("ARCHIVE_LIMIT_EXCEEDED",
                            "Archive exceeds maximum entry limit of " + maxEntries);
                }

                String name = entry.getName();
                if (name.startsWith("/") || name.startsWith("\\") || name.contains("..") || name.contains(":")) {
                    throw new BadRequestException("ARCHIVE_PATH_TRAVERSAL",
                            "Archive contains an unsafe entry path");
                }

                long declaredEntrySize = entry.getSize();
                if (declaredEntrySize > 0) {
                    totalDeclaredSize += declaredEntrySize;
                    if (totalDeclaredSize > maxUncompressed) {
                        throw new PayloadTooLargeException("ARCHIVE_SIZE_NOT_SUPPORTED",
                                "File size not supported: extracted archive contents exceed the "
                                        + formatLimitMb(maxUncompressed) + " limit");
                    }
                }

                int read;
                while ((read = zis.read(discardBuffer)) != -1) {
                    totalUncompressed += read;
                    if (totalUncompressed > maxUncompressed) {
                        throw new PayloadTooLargeException("ARCHIVE_SIZE_NOT_SUPPORTED",
                                "File size not supported: extracted archive contents exceed the "
                                        + formatLimitMb(maxUncompressed) + " limit");
                    }
                    if (compressedFileSize > 0 && totalUncompressed > 1_048_576L
                            && (totalUncompressed / Math.max(1L, compressedFileSize)) > maxRatio) {
                        throw new PayloadTooLargeException("ARCHIVE_SIZE_NOT_SUPPORTED",
                                "File size not supported: archive expansion ratio exceeds safe limit");
                    }
                }
                zis.closeEntry();
            }
        } catch (ZipException ex) {
            String msg = ex.getMessage() == null ? "" : ex.getMessage().toLowerCase(Locale.ROOT);
            if (msg.contains("encrypted")) {
                throw new BadRequestException("ENCRYPTED_ARCHIVE_REJECTED",
                        "Encrypted archives cannot be inspected and are rejected");
            }
            throw new BadRequestException("INVALID_ARCHIVE", "Archive appears malformed or corrupted");
        } catch (IOException ex) {
            throw new BadRequestException("INVALID_ARCHIVE", "Failed to inspect archive contents");
        }
    }

    private boolean isZipSignature(byte[] b) {
        if (b.length < 4) {
            return false;
        }
        return b[0] == 'P' && b[1] == 'K' && ((b[2] == 3 && b[3] == 4) || (b[2] == 5 && b[3] == 6));
    }

    private boolean startsWithAscii(byte[] b, String prefix) {
        return startsWithBytes(b, prefix.getBytes(StandardCharsets.US_ASCII));
    }

    private boolean startsWithBytes(byte[] b, byte[] prefix) {
        if (b.length < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (b[i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    private boolean containsDisallowedBinaryControlChars(byte[] b) {
        for (byte value : b) {
            int unsigned = value & 0xFF;
            if (unsigned == 0x00 || (unsigned < 0x09) || (unsigned > 0x0D && unsigned < 0x20 && unsigned != 0x1B)) {
                return true;
            }
        }
        return false;
    }

    private String formatLimitMb(long bytes) {
        long mb = Math.max(1L, bytes / (1024L * 1024L));
        return mb + " MB";
    }

    public record ValidationMetadata(String sanitizedFilename, String extension) {}
}
