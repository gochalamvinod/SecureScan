package com.securityscan.auth;

import com.securityscan.user.Role;

import java.util.UUID;

public record AuthResponse(
        UUID userId,
        String email,
        Role role,
        String accessToken,
        String tokenType,
        long expiresInSeconds
) {
}
