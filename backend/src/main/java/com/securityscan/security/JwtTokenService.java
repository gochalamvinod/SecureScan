package com.securityscan.security;

import com.securityscan.config.AppProperties;
import com.securityscan.user.AppUser;
import com.securityscan.user.Role;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import jakarta.annotation.PostConstruct;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;

@Service
public class JwtTokenService {

    private static final String DEV_SECRET_PREFIX = "local-dev-only-";

    private final AppProperties properties;
    private final JwtEncoder jwtEncoder;
    private final JwtDecoder jwtDecoder;

    public JwtTokenService(AppProperties properties) {
        this.properties = properties;
        String secret = properties.getSecurity().getJwtSecret();
        byte[] keyBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < 32) {
            throw new IllegalStateException("app.security.jwt-secret must be at least 32 bytes for HS256");
        }
        SecretKey key = new SecretKeySpec(keyBytes, "HmacSHA256");
        this.jwtEncoder = new NimbusJwtEncoder(new ImmutableSecret<>(key));
        this.jwtDecoder = NimbusJwtDecoder.withSecretKey(key)
                .macAlgorithm(MacAlgorithm.HS256)
                .build();
    }

    @PostConstruct
    void validateProductionSecret() {
        String secret = properties.getSecurity().getJwtSecret();
        if (properties.getSecurity().isRequireStrongSecret() && secret.startsWith(DEV_SECRET_PREFIX)) {
            throw new IllegalStateException(
                    "Production mode requires setting a strong JWT_SECRET instead of the default development secret.");
        }
    }

    public String issueToken(AppUser user) {
        Instant now = Instant.now();
        long ttl = properties.getSecurity().getJwtExpirationSeconds();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("securescan")
                .issuedAt(now)
                .expiresAt(now.plusSeconds(ttl))
                .subject(user.getId().toString())
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                .build();
        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    public AuthenticatedUser parseToken(String token) {
        try {
            Jwt jwt = jwtDecoder.decode(token);
            UUID userId = UUID.fromString(jwt.getSubject());
            String email = jwt.getClaimAsString("email");
            String roleStr = jwt.getClaimAsString("role");
            if (email == null || roleStr == null) {
                throw new JwtException("Missing required claims");
            }
            return new AuthenticatedUser(userId, email, Role.valueOf(roleStr));
        } catch (IllegalArgumentException ex) {
            throw new JwtException("Invalid token claims", ex);
        }
    }
}
