package com.securityscan;

import com.securityscan.engine.MockAntivirusEngine;
import com.securityscan.file.ScannedFile;
import com.securityscan.file.ScannedFileRepository;
import com.securityscan.retention.RetentionService;
import com.securityscan.user.AppUser;
import com.securityscan.user.AppUserRepository;
import com.securityscan.user.Role;
import jakarta.servlet.http.Cookie;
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
import java.util.Base64;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecureScanEndToEndIntegrationTest {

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

    @Autowired
    private RetentionService retentionService;

    @BeforeEach
    void resetEngine() {
        mockEngine.clearSimulatedFailure();
    }

    @Test
    void fullScanLifecycleOwnershipSecurityAndAdminRetryFlow() throws Exception {
        // 1. Unauthenticated requests must be rejected
        mockMvc.perform(get("/api/v1/scans"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));

        // 2. Register Alice and Bob
        String aliceEmail = "alice-" + UUID.randomUUID() + "@example.com";
        String aliceToken = registerUser(aliceEmail, "StrongPass123!");
        String bobToken = registerUser("bob-" + UUID.randomUUID() + "@example.com", "StrongPass123!");

        // Duplicate registration -> 409, invalid password -> 401
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + aliceEmail + "\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("EMAIL_ALREADY_EXISTS"));

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + aliceEmail + "\",\"password\":\"WrongPass!\"}"))
                .andExpect(status().isUnauthorized());

        // Current user endpoint + Actuator health
        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(aliceEmail));

        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));

        // Create an ADMIN user directly in repository
        String adminEmail = "admin-" + UUID.randomUUID() + "@example.com";
        userRepository.save(new AppUser(adminEmail, passwordEncoder.encode("AdminPass123!"), Role.ADMIN, Instant.now()));
        String adminToken = loginUser(adminEmail, "AdminPass123!");

        // 3. Alice uploads a clean file with path traversal filename
        MockMultipartFile cleanFile = new MockMultipartFile(
                "file",
                "../../secret/invoice.txt",
                "text/plain",
                "Quarterly financial statement".getBytes(StandardCharsets.UTF_8)
        );

        MvcResult uploadRes = mockMvc.perform(multipart("/api/v1/files")
                        .file(cleanFile)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("QUEUED"))
                .andReturn();

        JsonNode uploadJson = objectMapper.readTree(uploadRes.getResponse().getContentAsString());
        String scanId = uploadJson.get("scanId").asText();
        String fileId = uploadJson.get("fileId").asText();

        JsonNode detail = awaitTerminalStatus(scanId, aliceToken);
        assertThat(detail.get("status").asText()).isEqualTo("CLEAN_BY_ENGINE");
        assertThat(detail.get("verdict").asText()).isEqualTo("NO_KNOWN_THREAT_DETECTED");
        assertThat(detail.get("fileName").asText()).isEqualTo("invoice.txt");
        assertThat(detail.get("sha256").asText()).hasSize(64);
        assertThat(detail.get("disclaimer").asText()).contains("not a guarantee of safety");

        // 4. Downloadable JSON report works and sets attachment header
        mockMvc.perform(get("/api/v1/scans/" + scanId + "/report")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", org.hamcrest.Matchers.containsString("attachment")))
                .andExpect(jsonPath("$.scanId").value(scanId));

        // 5. Cross-user isolation: Bob cannot read Alice's scan, report, file metadata, or delete it
        mockMvc.perform(get("/api/v1/scans/" + scanId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/files/" + fileId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/v1/files/" + fileId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());

        // 6. Simulated threat detection triggers THREAT_DETECTED without writing AV triggers to host temp
        mockEngine.simulateNextThreat("Eicar-Signature");
        MockMultipartFile threatSample = new MockMultipartFile(
                "file", "eicar-sim.txt", "text/plain", "benign-test-payload".getBytes(StandardCharsets.UTF_8));
        MvcResult eicarUpload = mockMvc.perform(multipart("/api/v1/files")
                        .file(threatSample)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isAccepted())
                .andReturn();
        String eicarScanId = objectMapper.readTree(eicarUpload.getResponse().getContentAsString()).get("scanId").asText();
        JsonNode eicarDetail = awaitTerminalStatus(eicarScanId, aliceToken);
        assertThat(eicarDetail.get("status").asText()).isEqualTo("THREAT_DETECTED");
        assertThat(eicarDetail.get("threatName").asText()).isEqualTo("Eicar-Signature");

        // 7. Non-transient scanner failure produces SCAN_ERROR (never clean!) and Admin can retry
        mockEngine.simulateNextFailure("SCANNER_DOWN", "Simulated daemon failure", false);
        MockMultipartFile retryTarget = new MockMultipartFile(
                "file", "retry-doc.txt", "text/plain", "please retry me".getBytes(StandardCharsets.UTF_8));
        MvcResult failedUpload = mockMvc.perform(multipart("/api/v1/files")
                        .file(retryTarget)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isAccepted())
                .andReturn();
        String failedScanId = objectMapper.readTree(failedUpload.getResponse().getContentAsString()).get("scanId").asText();
        JsonNode failedDetail = awaitTerminalStatus(failedScanId, aliceToken);
        assertThat(failedDetail.get("status").asText()).isEqualTo("SCAN_ERROR");
        assertThat(failedDetail.get("disclaimer").asText()).contains("Do not treat this file as clean");

        // Regular user cannot hit admin endpoints
        mockMvc.perform(get("/api/v1/admin/health")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isForbidden());

        // Admin inspects failed jobs & retries scan
        mockMvc.perform(get("/api/v1/admin/scans/failed")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].scanId").value(failedScanId));

        mockMvc.perform(post("/api/v1/admin/scans/" + failedScanId + "/retry")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("QUEUED"));

        JsonNode retriedDetail = awaitTerminalStatus(failedScanId, aliceToken);
        assertThat(retriedDetail.get("status").asText()).isEqualTo("CLEAN_BY_ENGINE");

        // 8. Admin health & settings update
        mockMvc.perform(get("/api/v1/admin/health")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.overallStatus").value("UP"))
                .andExpect(jsonPath("$.scanner.available").value(true));

        mockMvc.perform(put("/api/v1/admin/settings")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"maxFileSizeBytes\": 4096, \"retentionDays\": 14}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.maxFileSizeBytes").value(4096))
                .andExpect(jsonPath("$.retentionDays").value(14));

        // 9. Updated maxFileSizeBytes rejects oversized upload with 413
        MockMultipartFile oversized = new MockMultipartFile(
                "file", "too-big.txt", "text/plain", new byte[5000]);
        mockMvc.perform(multipart("/api/v1/files")
                        .file(oversized)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isContentTooLarge())
                .andExpect(jsonPath("$.code").value("FILE_TOO_LARGE"));

        // Restore larger setting for subsequent tests
        mockMvc.perform(put("/api/v1/admin/settings")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"maxFileSizeBytes\": 10485760, \"retentionDays\": 30}"))
                .andExpect(status().isOk());

        // 10. Scan history (unfiltered + filtered), summary, admin audit events & manual retention run
        mockMvc.perform(get("/api/v1/scans")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(3));

        mockMvc.perform(get("/api/v1/scans?status=CLEAN_BY_ENGINE&search=invoice")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));

        mockMvc.perform(get("/api/v1/scans/summary")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalScans").value(3));

        mockMvc.perform(get("/api/v1/admin/audit-events")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items").isArray());

        mockMvc.perform(post("/api/v1/admin/retention/run")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deletedFiles").isNumber());

        // 11. Alice deletes her file
        mockMvc.perform(delete("/api/v1/files/" + fileId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/v1/files/" + fileId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNotFound());

        // Logout clears cookie
        mockMvc.perform(post("/api/v1/auth/logout"))
                .andExpect(status().isNoContent());
    }

    @Test
    void rejectsSecurityViolationsAndEnforcesCookieCsrf() throws Exception {
        String email = "sec-" + UUID.randomUUID() + "@example.com";
        registerUser(email, "SecurePass123!");

        // Login using cookies (no Bearer header in subsequent call)
        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"SecurePass123!\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie sessionCookie = loginResult.getResponse().getCookie("securescan_session");
        Cookie xsrfCookie = loginResult.getResponse().getCookie("XSRF-TOKEN");
        assertThat(sessionCookie).isNotNull();
        assertThat(xsrfCookie).isNotNull();

        // Cookie auth WITHOUT X-XSRF-TOKEN header must be blocked with 403
        MockMultipartFile validFile = new MockMultipartFile(
                "file", "ok.txt", "text/plain", "hello".getBytes(StandardCharsets.UTF_8));
        mockMvc.perform(multipart("/api/v1/files")
                        .file(validFile)
                        .cookie(sessionCookie, xsrfCookie))
                .andExpect(status().isForbidden());

        // Cookie auth WITH valid X-XSRF-TOKEN header succeeds
        MvcResult accepted = mockMvc.perform(multipart("/api/v1/files")
                        .file(validFile)
                        .cookie(sessionCookie, xsrfCookie)
                        .header("X-XSRF-TOKEN", xsrfCookie.getValue()))
                .andExpect(status().isAccepted())
                .andReturn();
        String scanId = objectMapper.readTree(accepted.getResponse().getContentAsString()).get("scanId").asText();
        awaitTerminalStatus(scanId, objectMapper.readTree(loginResult.getResponse().getContentAsString()).get("accessToken").asText());

        String token = objectMapper.readTree(loginResult.getResponse().getContentAsString()).get("accessToken").asText();

        // Empty file -> 400
        MockMultipartFile empty = new MockMultipartFile("file", "empty.txt", "text/plain", new byte[0]);
        mockMvc.perform(multipart("/api/v1/files")
                        .file(empty)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("EMPTY_FILE"));

        // Double extension -> 400
        MockMultipartFile doubleExt = new MockMultipartFile(
                "file", "invoice.pdf.exe", "application/pdf", "%PDF-1.7".getBytes(StandardCharsets.UTF_8));
        mockMvc.perform(multipart("/api/v1/files")
                        .file(doubleExt)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("DOUBLE_EXTENSION_REJECTED"));

        // Executable MZ disguised as .txt -> 400
        MockMultipartFile fakeTxt = new MockMultipartFile(
                "file", "notes.txt", "text/plain", new byte[]{'M', 'Z', 0x01, 0x02});
        mockMvc.perform(multipart("/api/v1/files")
                        .file(fakeTxt)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("EXECUTABLE_CONTENT_REJECTED"));

        // Zip with Zip Slip path traversal -> 400
        ByteArrayOutputStream zipOut = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(zipOut)) {
            zos.putNextEntry(new ZipEntry("../evil.txt"));
            zos.write("bad".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        MockMultipartFile evilZip = new MockMultipartFile(
                "file", "bundle.zip", "application/zip", zipOut.toByteArray());
        mockMvc.perform(multipart("/api/v1/files")
                        .file(evilZip)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("ARCHIVE_PATH_TRAVERSAL"));

        // Malformed multipart (missing 'file' part) -> 400
        mockMvc.perform(multipart("/api/v1/files")
                        .file(new MockMultipartFile("wrongPart", "a.txt", "text/plain", "hi".getBytes(StandardCharsets.UTF_8)))
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("MALFORMED_MULTIPART"));
    }

    @Test
    void retentionPurgesExpiredFilesAndMetadata() {
        AppUser user = userRepository.save(new AppUser(
                "ret-" + UUID.randomUUID() + "@example.com",
                passwordEncoder.encode("Password123!"),
                Role.USER,
                Instant.now()
        ));
        ScannedFile expired = new ScannedFile(
                user.getId(),
                "old.txt",
                UUID.randomUUID().toString(),
                12L,
                "a".repeat(64),
                "text/plain",
                Instant.now().minus(40, ChronoUnit.DAYS),
                Instant.now().minus(1, ChronoUnit.DAYS)
        );
        ScannedFile saved = fileRepository.saveAndFlush(expired);

        int purged = retentionService.purgeExpiredFiles(null);
        assertThat(purged).isGreaterThanOrEqualTo(1);
        assertThat(fileRepository.findById(saved.getId())).isEmpty();
    }

    private String registerUser(String email, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("accessToken").asText();
    }

    private String loginUser(String email, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("accessToken").asText();
    }

    private JsonNode awaitTerminalStatus(String scanId, String token) throws Exception {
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
        throw new AssertionError("Scan " + scanId + " did not reach terminal status within timeout");
    }
}
