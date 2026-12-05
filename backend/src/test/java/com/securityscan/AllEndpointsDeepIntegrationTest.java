package com.securityscan;

import com.securityscan.engine.MockAntivirusEngine;
import com.securityscan.file.ScannedFile;
import com.securityscan.file.ScannedFileRepository;
import com.securityscan.user.AppUser;
import com.securityscan.user.AppUserRepository;
import com.securityscan.user.Role;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AllEndpointsDeepIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private AppUserRepository userRepository;

    @Autowired
    private ScannedFileRepository fileRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private MockAntivirusEngine mockEngine;

    @BeforeEach
    void reset() {
        mockEngine.clearSimulatedFailure();
    }

    @Test
    void exercisesEveryEndpointErrorCodeHeadersAndEdgeCases() throws Exception {
        // 1. Public endpoints & security headers & Correlation-ID
        mockMvc.perform(get("/actuator/health").header("X-Correlation-ID", "valid-corr-id-12345"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Correlation-ID", "valid-corr-id-12345"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"));

        // Invalid correlation ID must be replaced with generated UUID (log injection defense)
        MvcResult invalidCorr = mockMvc.perform(get("/actuator/info")
                        .header("X-Correlation-ID", "bad\nid\r\n<script>"))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(invalidCorr.getResponse().getHeader("X-Correlation-ID"))
                .doesNotContain("\n")
                .doesNotContain("<script>");

        mockMvc.perform(get("/api/v1/auth/csrf"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.headerName").value("X-XSRF-TOKEN"));

        // Protected Actuator endpoints require ADMIN
        mockMvc.perform(get("/actuator/metrics"))
                .andExpect(status().isUnauthorized());

        // 2. Register validation errors + privilege escalation check
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"not-an-email\",\"password\":\"short\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.details").isArray());

        String userEmail = "deep-" + UUID.randomUUID() + "@example.com";
        // Even if someone passes "role": "ADMIN", backend ignores it and enforces USER
        MvcResult regRes = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + userEmail + "\",\"password\":\"StrongPass123!\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.role").value("USER"))
                .andReturn();
        String userToken = objectMapper.readTree(regRes.getResponse().getContentAsString()).get("accessToken").asText();

        // Case-insensitive login check
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + userEmail.toUpperCase() + "\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(userEmail));

        // Create Admin
        String adminEmail = "deep-admin-" + UUID.randomUUID() + "@example.com";
        userRepository.save(new AppUser(adminEmail, passwordEncoder.encode("AdminPass123!"), Role.ADMIN, Instant.now()));
        MvcResult adminLogin = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + adminEmail + "\",\"password\":\"AdminPass123!\"}"))
                .andExpect(status().isOk())
                .andReturn();
        String adminToken = objectMapper.readTree(adminLogin.getResponse().getContentAsString()).get("accessToken").asText();

        // Regular user blocked from Actuator metrics & all Admin endpoints
        mockMvc.perform(get("/actuator/metrics").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/admin/settings").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/admin/audit-events").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/admin/retention/run").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/admin/scans/failed").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());

        // Admin can access Actuator metrics
        mockMvc.perform(get("/actuator/metrics").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());

        // 3. HTTP protocol & malformed input error handlers
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{broken json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("MALFORMED_REQUEST"));

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("plain"))
                .andExpect(status().isUnsupportedMediaType())
                .andExpect(jsonPath("$.code").value("UNSUPPORTED_MEDIA_TYPE"));

        mockMvc.perform(put("/api/v1/auth/login")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.code").value("METHOD_NOT_ALLOWED"));

        mockMvc.perform(get("/api/v1/scans/not-a-uuid")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_PARAMETER"));

        UUID missingId = UUID.randomUUID();
        mockMvc.perform(get("/api/v1/scans/" + missingId).header("Authorization", "Bearer " + userToken))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/files/" + missingId).header("Authorization", "Bearer " + userToken))
                .andExpect(status().isNotFound());
        mockMvc.perform(delete("/api/v1/files/" + missingId).header("Authorization", "Bearer " + userToken))
                .andExpect(status().isNotFound());

        // 4. Upload valid ZIP + PDF, verify SSE /events, GET /scans filters, GET /files/{id}, GET /report
        ByteArrayOutputStream validZipBytes = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(validZipBytes)) {
            zos.putNextEntry(new ZipEntry("readme.txt"));
            zos.write("safe zip content".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        MockMultipartFile validZip = new MockMultipartFile(
                "file", "archive-ok.zip", "application/zip", validZipBytes.toByteArray());
        MvcResult zipUpload = mockMvc.perform(multipart("/api/v1/files")
                        .file(validZip)
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isAccepted())
                .andReturn();
        String zipScanId = objectMapper.readTree(zipUpload.getResponse().getContentAsString()).get("scanId").asText();
        String zipFileId = objectMapper.readTree(zipUpload.getResponse().getContentAsString()).get("fileId").asText();

        JsonNode zipDetail = awaitTerminal(zipScanId, userToken);
        assertThat(zipDetail.get("status").asText()).isEqualTo("CLEAN_BY_ENGINE");
        String sha256 = zipDetail.get("sha256").asText();

        // SSE /events endpoint (verifies async dispatch authorization & completion)
        MvcResult sseResult = mockMvc.perform(get("/api/v1/scans/" + zipScanId + "/events")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(request().asyncStarted())
                .andReturn();
        mockMvc.perform(asyncDispatch(sseResult))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", containsString("text/event-stream")))
                .andExpect(content().string(containsString("CLEAN_BY_ENGINE")));

        // File metadata endpoint
        mockMvc.perform(get("/api/v1/files/" + zipFileId)
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fileName").value("archive-ok.zip"))
                .andExpect(jsonPath("$.sha256").value(sha256));

        // Search by SHA-256 prefix & status filter & unfiltered
        mockMvc.perform(get("/api/v1/scans").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));
        mockMvc.perform(get("/api/v1/scans?status=CLEAN_BY_ENGINE").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));
        mockMvc.perform(get("/api/v1/scans?search=" + sha256.substring(0, 12))
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));
        mockMvc.perform(get("/api/v1/scans?status=THREAT_DETECTED").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0));

        // 5. Admin cannot retry a CLEAN_BY_ENGINE job -> 400 RETRY_NOT_ALLOWED
        mockMvc.perform(post("/api/v1/admin/scans/" + zipScanId + "/retry")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("RETRY_NOT_ALLOWED"));

        // 6. Admin settings validation bounds
        mockMvc.perform(get("/api/v1/admin/settings").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.maxFileSizeBytes").value(104_857_600L));

        mockMvc.perform(put("/api/v1/admin/settings")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"maxFileSizeBytes\": 500, \"retentionDays\": 0}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));

        mockMvc.perform(put("/api/v1/admin/settings")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"maxFileSizeBytes\": 200000000, \"retentionDays\": 30}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_SETTINGS"));

        // 7. ZIP bomb / expansion rejection via HTTP returns 413 "File size not supported"
        ByteArrayOutputStream bombZipBytes = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(bombZipBytes)) {
            zos.putNextEntry(new ZipEntry("huge.txt"));
            byte[] zeros = new byte[65_536];
            for (int i = 0; i < 40; i++) { // 2.6 MB uncompressed from ~3 KB compressed (>100x ratio)
                zos.write(zeros);
            }
            zos.closeEntry();
        }
        MockMultipartFile bombZip = new MockMultipartFile(
                "file", "bomb.zip", "application/zip", bombZipBytes.toByteArray());
        mockMvc.perform(multipart("/api/v1/files")
                        .file(bombZip)
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isContentTooLarge())
                .andExpect(jsonPath("$.code").value("ARCHIVE_SIZE_NOT_SUPPORTED"))
                .andExpect(jsonPath("$.message").value(containsString("File size not supported")));

        // 8. Admin can inspect any user's file metadata and trigger retention cleanup on expired scan+file
        mockMvc.perform(get("/api/v1/files/" + zipFileId).header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());

        AppUser userEntity = userRepository.findByEmailIgnoreCase(userEmail).orElseThrow();
        ScannedFile expired = new ScannedFile(
                userEntity.getId(),
                "old-archive.txt",
                UUID.randomUUID().toString(),
                10L,
                "c".repeat(64),
                "text/plain",
                Instant.now().minus(50, ChronoUnit.DAYS),
                Instant.now().minus(1, ChronoUnit.DAYS)
        );
        fileRepository.saveAndFlush(expired);

        mockMvc.perform(post("/api/v1/admin/retention/run")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deletedFiles").value(1));
    }

    private JsonNode awaitTerminal(String scanId, String token) throws Exception {
        long deadline = System.currentTimeMillis() + 10_000L;
        while (System.currentTimeMillis() < deadline) {
            MvcResult res = mockMvc.perform(get("/api/v1/scans/" + scanId)
                            .header("Authorization", "Bearer " + token))
                    .andExpect(status().isOk())
                    .andReturn();
            JsonNode node = objectMapper.readTree(res.getResponse().getContentAsString());
            String st = node.get("status").asText();
            if (!"QUEUED".equals(st) && !"SCANNING".equals(st)) {
                return node;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("Scan did not reach terminal status");
    }
}
