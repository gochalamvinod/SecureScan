package com.securityscan.file;

import java.util.UUID;

public record FileUploadResponse(
        UUID fileId,
        UUID scanId,
        String status,
        String message
) {
}
