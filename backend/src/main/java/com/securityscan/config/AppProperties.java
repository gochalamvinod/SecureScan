package com.securityscan.config;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.util.List;

@Validated
@ConfigurationProperties(prefix = "app")
public class AppProperties {

    @NotBlank
    private String quarantineDir = "./private-quarantine";

    @Min(1024)
    private long maxFileSizeBytes = 104_857_600L;

    @Min(1024)
    private long maxHardFileSizeBytes = 104_857_600L;

    private Retention retention = new Retention();
    private Upload upload = new Upload();
    private Scanner scanner = new Scanner();
    private Clamav clamav = new Clamav();
    private Security security = new Security();
    private BootstrapAdmin bootstrapAdmin = new BootstrapAdmin();

    public String getQuarantineDir() {
        return quarantineDir;
    }

    public void setQuarantineDir(String quarantineDir) {
        this.quarantineDir = quarantineDir;
    }

    public long getMaxFileSizeBytes() {
        return maxFileSizeBytes;
    }

    public void setMaxFileSizeBytes(long maxFileSizeBytes) {
        this.maxFileSizeBytes = maxFileSizeBytes;
    }

    public long getMaxHardFileSizeBytes() {
        return maxHardFileSizeBytes;
    }

    public void setMaxHardFileSizeBytes(long maxHardFileSizeBytes) {
        this.maxHardFileSizeBytes = maxHardFileSizeBytes;
    }

    public Retention getRetention() {
        return retention;
    }

    public void setRetention(Retention retention) {
        this.retention = retention;
    }

    public Upload getUpload() {
        return upload;
    }

    public void setUpload(Upload upload) {
        this.upload = upload;
    }

    public Scanner getScanner() {
        return scanner;
    }

    public void setScanner(Scanner scanner) {
        this.scanner = scanner;
    }

    public Clamav getClamav() {
        return clamav;
    }

    public void setClamav(Clamav clamav) {
        this.clamav = clamav;
    }

    public Security getSecurity() {
        return security;
    }

    public void setSecurity(Security security) {
        this.security = security;
    }

    public BootstrapAdmin getBootstrapAdmin() {
        return bootstrapAdmin;
    }

    public void setBootstrapAdmin(BootstrapAdmin bootstrapAdmin) {
        this.bootstrapAdmin = bootstrapAdmin;
    }

    public static class Retention {
        @Min(1)
        @Max(3650)
        private int defaultDays = 30;

        @NotBlank
        private String cleanupCron = "0 0 * * * *";

        public int getDefaultDays() {
            return defaultDays;
        }

        public void setDefaultDays(int defaultDays) {
            this.defaultDays = defaultDays;
        }

        public String getCleanupCron() {
            return cleanupCron;
        }

        public void setCleanupCron(String cleanupCron) {
            this.cleanupCron = cleanupCron;
        }
    }

    public static class Upload {
        @NotEmpty
        private List<String> allowedExtensions = List.of(
                "txt", "pdf", "png", "jpg", "jpeg", "gif", "webp",
                "csv", "json", "xml", "md", "doc", "docx", "xls", "xlsx",
                "ppt", "pptx", "zip", "gz", "log"
        );

        @Min(1)
        private int archiveMaxEntries = 1000;

        @Min(1024)
        private long archiveMaxUncompressedBytes = 524_288_000L;

        @Min(2)
        private int archiveMaxCompressionRatio = 100;

        @Min(1)
        private int maxActiveJobsPerUser = 20;

        public List<String> getAllowedExtensions() {
            return allowedExtensions;
        }

        public void setAllowedExtensions(List<String> allowedExtensions) {
            this.allowedExtensions = allowedExtensions;
        }

        public int getArchiveMaxEntries() {
            return archiveMaxEntries;
        }

        public void setArchiveMaxEntries(int archiveMaxEntries) {
            this.archiveMaxEntries = archiveMaxEntries;
        }

        public long getArchiveMaxUncompressedBytes() {
            return archiveMaxUncompressedBytes;
        }

        public void setArchiveMaxUncompressedBytes(long archiveMaxUncompressedBytes) {
            this.archiveMaxUncompressedBytes = archiveMaxUncompressedBytes;
        }

        public int getArchiveMaxCompressionRatio() {
            return archiveMaxCompressionRatio;
        }

        public void setArchiveMaxCompressionRatio(int archiveMaxCompressionRatio) {
            this.archiveMaxCompressionRatio = archiveMaxCompressionRatio;
        }

        public int getMaxActiveJobsPerUser() {
            return maxActiveJobsPerUser;
        }

        public void setMaxActiveJobsPerUser(int maxActiveJobsPerUser) {
            this.maxActiveJobsPerUser = maxActiveJobsPerUser;
        }
    }

    public static class Scanner {
        @NotBlank
        private String mode = "clamav";

        @Min(1)
        @Max(10)
        private int maxAttempts = 3;

        @Min(10)
        private long retryBackoffMs = 1500L;

        @Min(100)
        private long pendingPollMs = 5000L;

        private Worker worker = new Worker();

        public String getMode() {
            return mode;
        }

        public void setMode(String mode) {
            this.mode = mode;
        }

        public int getMaxAttempts() {
            return maxAttempts;
        }

        public void setMaxAttempts(int maxAttempts) {
            this.maxAttempts = maxAttempts;
        }

        public long getRetryBackoffMs() {
            return retryBackoffMs;
        }

        public void setRetryBackoffMs(long retryBackoffMs) {
            this.retryBackoffMs = retryBackoffMs;
        }

        public long getPendingPollMs() {
            return pendingPollMs;
        }

        public void setPendingPollMs(long pendingPollMs) {
            this.pendingPollMs = pendingPollMs;
        }

        public Worker getWorker() {
            return worker;
        }

        public void setWorker(Worker worker) {
            this.worker = worker;
        }

        public static class Worker {
            @Min(1)
            private int corePoolSize = 2;
            @Min(1)
            private int maxPoolSize = 4;
            @Min(1)
            private int queueCapacity = 50;

            public int getCorePoolSize() {
                return corePoolSize;
            }

            public void setCorePoolSize(int corePoolSize) {
                this.corePoolSize = corePoolSize;
            }

            public int getMaxPoolSize() {
                return maxPoolSize;
            }

            public void setMaxPoolSize(int maxPoolSize) {
                this.maxPoolSize = maxPoolSize;
            }

            public int getQueueCapacity() {
                return queueCapacity;
            }

            public void setQueueCapacity(int queueCapacity) {
                this.queueCapacity = queueCapacity;
            }
        }
    }

    public static class Clamav {
        @NotBlank
        private String host = "localhost";

        @Min(1)
        @Max(65535)
        private int port = 3310;

        @Min(100)
        private int connectTimeoutMs = 2000;

        @Min(500)
        private int scanTimeoutMs = 60000;

        @Min(1)
        private int maxConcurrentScans = 4;

        @Min(1)
        private int signatureStaleHours = 72;

        public String getHost() {
            return host;
        }

        public void setHost(String host) {
            this.host = host;
        }

        public int getPort() {
            return port;
        }

        public void setPort(int port) {
            this.port = port;
        }

        public int getConnectTimeoutMs() {
            return connectTimeoutMs;
        }

        public void setConnectTimeoutMs(int connectTimeoutMs) {
            this.connectTimeoutMs = connectTimeoutMs;
        }

        public int getScanTimeoutMs() {
            return scanTimeoutMs;
        }

        public void setScanTimeoutMs(int scanTimeoutMs) {
            this.scanTimeoutMs = scanTimeoutMs;
        }

        public int getMaxConcurrentScans() {
            return maxConcurrentScans;
        }

        public void setMaxConcurrentScans(int maxConcurrentScans) {
            this.maxConcurrentScans = maxConcurrentScans;
        }

        public int getSignatureStaleHours() {
            return signatureStaleHours;
        }

        public void setSignatureStaleHours(int signatureStaleHours) {
            this.signatureStaleHours = signatureStaleHours;
        }
    }

    public static class Security {
        @NotBlank
        private String jwtSecret;

        @Min(60)
        private long jwtExpirationSeconds = 3600L;

        @NotBlank
        private String cookieName = "securescan_session";

        private boolean cookieSecure = false;

        private boolean requireStrongSecret = false;

        private List<String> corsAllowedOrigins = List.of("http://localhost:5173", "http://localhost:3000");

        private RateLimit rateLimit = new RateLimit();

        public String getJwtSecret() {
            return jwtSecret;
        }

        public void setJwtSecret(String jwtSecret) {
            this.jwtSecret = jwtSecret;
        }

        public long getJwtExpirationSeconds() {
            return jwtExpirationSeconds;
        }

        public void setJwtExpirationSeconds(long jwtExpirationSeconds) {
            this.jwtExpirationSeconds = jwtExpirationSeconds;
        }

        public String getCookieName() {
            return cookieName;
        }

        public void setCookieName(String cookieName) {
            this.cookieName = cookieName;
        }

        public boolean isCookieSecure() {
            return cookieSecure;
        }

        public void setCookieSecure(boolean cookieSecure) {
            this.cookieSecure = cookieSecure;
        }

        public boolean isRequireStrongSecret() {
            return requireStrongSecret;
        }

        public void setRequireStrongSecret(boolean requireStrongSecret) {
            this.requireStrongSecret = requireStrongSecret;
        }

        public List<String> getCorsAllowedOrigins() {
            return corsAllowedOrigins;
        }

        public void setCorsAllowedOrigins(List<String> corsAllowedOrigins) {
            this.corsAllowedOrigins = corsAllowedOrigins;
        }

        public RateLimit getRateLimit() {
            return rateLimit;
        }

        public void setRateLimit(RateLimit rateLimit) {
            this.rateLimit = rateLimit;
        }

        public static class RateLimit {
            @Min(1)
            private int authRequestsPerMinute = 30;
            @Min(1)
            private int uploadRequestsPerMinute = 20;

            public int getAuthRequestsPerMinute() {
                return authRequestsPerMinute;
            }

            public void setAuthRequestsPerMinute(int authRequestsPerMinute) {
                this.authRequestsPerMinute = authRequestsPerMinute;
            }

            public int getUploadRequestsPerMinute() {
                return uploadRequestsPerMinute;
            }

            public void setUploadRequestsPerMinute(int uploadRequestsPerMinute) {
                this.uploadRequestsPerMinute = uploadRequestsPerMinute;
            }
        }
    }

    public static class BootstrapAdmin {
        private boolean enabled = false;
        private String email = "admin@securescan.local";
        private String password = "";

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }
    }
}
