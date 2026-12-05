package com.securityscan.auth;

import com.securityscan.common.ApiException;
import com.securityscan.common.AuditService;
import com.securityscan.common.ConflictException;
import com.securityscan.config.AppProperties;
import com.securityscan.security.JwtTokenService;
import com.securityscan.user.AppUser;
import com.securityscan.user.AppUserRepository;
import com.securityscan.user.Role;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Locale;
import java.util.Map;

@Service
public class AuthService {

    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenService tokenService;
    private final AppProperties properties;
    private final AuditService auditService;

    public AuthService(
            AppUserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtTokenService tokenService,
            AppProperties properties,
            AuditService auditService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenService = tokenService;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional
    public AuthResponse register(RegisterRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new ConflictException("EMAIL_ALREADY_EXISTS", "An account with that email already exists");
        }
        AppUser saved = userRepository.save(new AppUser(
                normalizedEmail,
                passwordEncoder.encode(request.password()),
                Role.USER,
                Instant.now()
        ));
        auditService.record(saved.getId(), "USER_REGISTERED", saved.getId(), Map.of("role", saved.getRole().name()));
        return toAuthResponse(saved);
    }

    @Transactional(readOnly = true)
    public AuthResponse login(AuthRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);
        AppUser user = userRepository.findByEmailIgnoreCase(normalizedEmail)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid email or password"));
        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            auditService.record(user.getId(), "LOGIN_FAILED", user.getId(), Map.of());
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid email or password");
        }
        auditService.record(user.getId(), "USER_LOGGED_IN", user.getId(), Map.of());
        return toAuthResponse(user);
    }

    private AuthResponse toAuthResponse(AppUser user) {
        String token = tokenService.issueToken(user);
        return new AuthResponse(
                user.getId(),
                user.getEmail(),
                user.getRole(),
                token,
                "Bearer",
                properties.getSecurity().getJwtExpirationSeconds()
        );
    }
}
