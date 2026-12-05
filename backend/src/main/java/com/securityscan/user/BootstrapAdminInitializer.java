package com.securityscan.user;

import com.securityscan.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Locale;

@Component
public class BootstrapAdminInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdminInitializer.class);

    private final AppProperties properties;
    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public BootstrapAdminInitializer(
            AppProperties properties,
            AppUserRepository userRepository,
            PasswordEncoder passwordEncoder) {
        this.properties = properties;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(ApplicationArguments args) {
        AppProperties.BootstrapAdmin adminCfg = properties.getBootstrapAdmin();
        if (!adminCfg.isEnabled()) {
            return;
        }
        String email = adminCfg.getEmail() == null ? "" : adminCfg.getEmail().trim().toLowerCase(Locale.ROOT);
        String password = adminCfg.getPassword();
        if (email.isBlank() || password == null || password.length() < 10) {
            log.warn("Bootstrap admin enabled, but email or password (min 10 chars) is missing; skipping.");
            return;
        }
        if (userRepository.existsByEmailIgnoreCase(email)) {
            return;
        }
        AppUser admin = new AppUser(email, passwordEncoder.encode(password), Role.ADMIN, Instant.now());
        userRepository.save(admin);
        log.info("Bootstrapped initial ADMIN account for {}", email);
    }
}
