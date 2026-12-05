package com.securityscan.auth;

import com.securityscan.user.Role;

import java.util.List;
import java.util.UUID;

public record CurrentUserResponse(
        UUID userId,
        String email,
        Role role,
        long maxFileSizeBytes,
        int retentionDays,
        List<String> allowedExtensions
) {
}
