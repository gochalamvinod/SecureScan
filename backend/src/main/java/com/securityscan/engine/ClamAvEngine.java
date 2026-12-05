package com.securityscan.engine;

import com.securityscan.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.concurrent.Semaphore;

@Component
@ConditionalOnProperty(name = "app.scanner.mode", havingValue = "clamav", matchIfMissing = true)
public class ClamAvEngine implements AntivirusEngine {

    private static final Logger log = LoggerFactory.getLogger(ClamAvEngine.class);
    private static final String ENGINE_NAME = "ClamAV";
    private static final int CHUNK_SIZE = 32 * 1024;
    private static final byte[] PING_CMD = "zPING\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] VERSION_CMD = "zVERSION\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] INSTREAM_CMD = "zINSTREAM\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] END_OF_STREAM = new byte[]{0, 0, 0, 0};

    private static final DateTimeFormatter CLAMD_DATE_FMT =
            DateTimeFormatter.ofPattern("EEE MMM ppd HH:mm:ss yyyy", Locale.ENGLISH);

    private final AppProperties properties;
    private final Semaphore concurrencyLimiter;

    public ClamAvEngine(AppProperties properties) {
        this.properties = properties;
        this.concurrencyLimiter = new Semaphore(properties.getClamav().getMaxConcurrentScans());
    }

    @Override
    public ScanEngineResult scan(Path quarantinedFile) {
        long startNanos = System.nanoTime();
        boolean acquired = false;
        try {
            concurrencyLimiter.acquire();
            acquired = true;

            String versionLine = queryVersionSafe();
            ParsedVersion parsedVersion = parseVersionString(versionLine);

            String response = executeInstream(quarantinedFile);
            long durationMs = Duration.ofNanos(System.nanoTime() - startNanos).toMillis();

            return mapResponse(response, parsedVersion, durationMs);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new ScanEngineException("SCAN_INTERRUPTED", "Scan interrupted while waiting for ClamAV slot", true, ex);
        } finally {
            if (acquired) {
                concurrencyLimiter.release();
            }
        }
    }

    @Override
    public EngineHealth checkHealth() {
        try {
            String pong = sendSimpleCommand(PING_CMD);
            if (!"PONG".equalsIgnoreCase(pong.trim())) {
                return new EngineHealth(ENGINE_NAME, false, null, null, null, true,
                        "Unexpected PING response from ClamAV: " + pong);
            }
            String versionRaw = sendSimpleCommand(VERSION_CMD);
            ParsedVersion parsed = parseVersionString(versionRaw);
            boolean stale = isSignatureStale(parsed.signatureUpdatedAt());
            String msg = stale
                    ? "ClamAV reachable, but signature database appears older than "
                            + properties.getClamav().getSignatureStaleHours() + " hours"
                    : "ClamAV daemon healthy and signatures up to date";
            return new EngineHealth(
                    ENGINE_NAME,
                    true,
                    parsed.engineVersion(),
                    parsed.signatureVersion(),
                    parsed.signatureUpdatedAt(),
                    stale,
                    msg
            );
        } catch (Exception ex) {
            return new EngineHealth(ENGINE_NAME, false, null, null, null, true,
                    "ClamAV unreachable: " + ex.getMessage());
        }
    }

    String executeInstream(Path quarantinedFile) {
        AppProperties.Clamav cfg = properties.getClamav();
        try (Socket socket = openSocket(cfg.getScanTimeoutMs());
             OutputStream out = socket.getOutputStream();
             InputStream in = socket.getInputStream();
             InputStream fileStream = Files.newInputStream(quarantinedFile)) {

            out.write(INSTREAM_CMD);
            byte[] buffer = new byte[CHUNK_SIZE];
            ByteBuffer lenBuf = ByteBuffer.allocate(4);

            int read;
            while ((read = fileStream.read(buffer)) != -1) {
                lenBuf.clear();
                lenBuf.putInt(read);
                out.write(lenBuf.array());
                out.write(buffer, 0, read);
            }
            out.write(END_OF_STREAM);
            out.flush();

            return readNullTerminatedResponse(in);
        } catch (SocketTimeoutException ex) {
            throw new ScanEngineException("SCANNER_TIMEOUT", "ClamAV scan timed out", true, ex);
        } catch (IOException ex) {
            throw new ScanEngineException("SCANNER_UNAVAILABLE", "ClamAV daemon communication error", true, ex);
        }
    }

    ScanEngineResult mapResponse(String response, ParsedVersion version, long durationMs) {
        if (response == null || response.isBlank()) {
            throw new ScanEngineException("EMPTY_SCANNER_RESPONSE", "ClamAV returned an empty response", true);
        }
        String trimmed = response.trim();
        if (trimmed.equals("stream: OK")) {
            return new ScanEngineResult(
                    ENGINE_NAME,
                    version.engineVersion(),
                    version.signatureVersion(),
                    false,
                    null,
                    durationMs
            );
        }
        if (trimmed.startsWith("stream:") && trimmed.endsWith("FOUND")) {
            String body = trimmed.substring("stream:".length(), trimmed.length() - "FOUND".length()).trim();
            String threatName = body.isEmpty() ? "UnknownThreat" : body;
            return new ScanEngineResult(
                    ENGINE_NAME,
                    version.engineVersion(),
                    version.signatureVersion(),
                    true,
                    threatName,
                    durationMs
            );
        }
        if (trimmed.contains("INSTREAM size limit exceeded")) {
            throw new ScanEngineException("SCANNER_SIZE_LIMIT", "ClamAV stream size limit exceeded", false);
        }
        throw new ScanEngineException("SCANNER_ERROR_RESPONSE", "ClamAV returned error: " + trimmed, true);
    }

    ParsedVersion parseVersionString(String raw) {
        if (raw == null || raw.isBlank()) {
            return new ParsedVersion("unknown", "unknown", null);
        }
        String[] parts = raw.trim().split("/");
        String engineVer = parts.length >= 1 ? parts[0].replace("ClamAV", "").trim() : "unknown";
        String sigVer = parts.length >= 2 ? parts[1].trim() : "unknown";
        Instant sigDate = null;
        if (parts.length >= 3) {
            try {
                // ClamAV omits TZ in its standard string; interpret as UTC fallback
                var ldt = java.time.LocalDateTime.parse(parts[2].trim().replaceAll("\\s+", " "),
                        DateTimeFormatter.ofPattern("EEE MMM d HH:mm:ss yyyy", Locale.ENGLISH));
                sigDate = ldt.toInstant(java.time.ZoneOffset.UTC);
            } catch (DateTimeParseException ignored) {
                try {
                    sigDate = ZonedDateTime.parse(parts[2].trim(), CLAMD_DATE_FMT).toInstant();
                } catch (DateTimeParseException ignoredAgain) {
                    sigDate = null;
                }
            }
        }
        return new ParsedVersion(engineVer, sigVer, sigDate);
    }

    private String queryVersionSafe() {
        try {
            return sendSimpleCommand(VERSION_CMD);
        } catch (IOException ex) {
            log.debug("Failed to query ClamAV version prior to scan", ex);
            return null;
        }
    }

    private String sendSimpleCommand(byte[] command) throws IOException {
        AppProperties.Clamav cfg = properties.getClamav();
        try (Socket socket = openSocket(cfg.getConnectTimeoutMs());
             OutputStream out = socket.getOutputStream();
             InputStream in = socket.getInputStream()) {
            out.write(command);
            out.flush();
            return readNullTerminatedResponse(in);
        }
    }

    private Socket openSocket(int soTimeoutMs) throws IOException {
        AppProperties.Clamav cfg = properties.getClamav();
        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(cfg.getHost(), cfg.getPort()), cfg.getConnectTimeoutMs());
        socket.setSoTimeout(soTimeoutMs);
        return socket;
    }

    private String readNullTerminatedResponse(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(128);
        int b;
        int limit = 8192;
        while ((b = in.read()) != -1) {
            if (b == 0) {
                break;
            }
            baos.write(b);
            if (baos.size() >= limit) {
                break;
            }
        }
        return baos.toString(StandardCharsets.UTF_8);
    }

    private boolean isSignatureStale(Instant signatureUpdatedAt) {
        if (signatureUpdatedAt == null) {
            return false;
        }
        Duration age = Duration.between(signatureUpdatedAt, Instant.now());
        return age.toHours() > properties.getClamav().getSignatureStaleHours();
    }

    record ParsedVersion(String engineVersion, String signatureVersion, Instant signatureUpdatedAt) {}
}
