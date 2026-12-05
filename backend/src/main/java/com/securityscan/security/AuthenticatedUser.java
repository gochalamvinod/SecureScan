package com.securityscan.security;

import com.securityscan.user.Role;

import java.util.UUID;

public record AuthenticatedUser(
        UUID userId,
        String email,
        Role role
) {
    public boolean isAdmin() {
        return role == Role.ADMIN;
    }
}
