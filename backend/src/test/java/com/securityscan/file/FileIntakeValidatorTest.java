package com.securityscan.file;

import com.securityscan.common.BadRequestException;
import com.securityscan.common.PayloadTooLargeException;
import com.securityscan.config.AppProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FileIntakeValidatorTest {

    @TempDir
    Path tempDir;

    private FileIntakeValidator validator;

    @BeforeEach
    void setUp() {
        AppProperties props = new AppProperties();
        props.getUpload().setArchiveMaxEntries(5);
        props.getUpload().setArchiveMaxUncompressedBytes(10_000);
        props.getUpload().setArchiveMaxCompressionRatio(5);
        validator = new FileIntakeValidator(props);
    }

    @Test
    void sanitizeStripsPathTraversalAndKeepsSafeBasename() {
        var meta = validator.validateFilenameAndMetadata("../../etc/passwd.txt", "text/plain");
        assertThat(meta.sanitizedFilename()).isEqualTo("passwd.txt");
        assertThat(meta.extension()).isEqualTo("txt");

        var winMeta = validator.validateFilenameAndMetadata("..\\..\\Users\\admin\\report.pdf", "application/pdf");
        assertThat(winMeta.sanitizedFilename()).isEqualTo("report.pdf");
    }

    @Test
    void rejectsDisallowedAndDoubleExtensionsAndNullBytes() {
        assertThatThrownBy(() -> validator.validateFilenameAndMetadata("script.exe", "application/octet-stream"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> validator.validateFilenameAndMetadata("invoice.pdf.exe", "application/pdf"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> validator.validateFilenameAndMetadata("invoice.exe.pdf", "application/pdf"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> validator.validateFilenameAndMetadata("evil\0.txt", "text/plain"))
                .isInstanceOf(BadRequestException.class);
    }

    @Test
    void rejectsMismatchedMimeAndExecutableMagicBytes() throws Exception {
        assertThatThrownBy(() -> validator.validateFilenameAndMetadata("photo.png", "application/pdf"))
                .isInstanceOf(BadRequestException.class);

        Path exeDisguisedAsPdf = tempDir.resolve("fake.pdf");
        Files.write(exeDisguisedAsPdf, new byte[]{'M', 'Z', 0x00, 0x01, 0x02});
        assertThatThrownBy(() -> validator.inspectStoredContent(exeDisguisedAsPdf, "pdf", 5))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("Executable");

        Path textDisguisedAsPng = tempDir.resolve("fake.png");
        Files.writeString(textDisguisedAsPng, "not a png");
        assertThatThrownBy(() -> validator.inspectStoredContent(textDisguisedAsPng, "png", 9))
                .isInstanceOf(BadRequestException.class);
    }

    @Test
    void acceptsValidPdfAndText() throws Exception {
        Path validPdf = tempDir.resolve("doc.pdf");
        Files.writeString(validPdf, "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n");
        String detected = validator.inspectStoredContent(validPdf, "pdf", Files.size(validPdf));
        assertThat(detected).isEqualTo("application/pdf");
    }

    @Test
    void validatesSupportedFormatsAndRejectsSpoofedHeaders() throws Exception {
        Path png = tempDir.resolve("img.png");
        Files.write(png, new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00});
        assertThat(validator.inspectStoredContent(png, "png", Files.size(png))).isEqualTo("image/png");

        Path jpg = tempDir.resolve("photo.jpg");
        Files.write(jpg, new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0});
        assertThat(validator.inspectStoredContent(jpg, "jpg", Files.size(jpg))).isEqualTo("image/jpeg");

        Path gif = tempDir.resolve("anim.gif");
        Files.writeString(gif, "GIF89a...");
        assertThat(validator.inspectStoredContent(gif, "gif", Files.size(gif))).isEqualTo("image/gif");

        Path webp = tempDir.resolve("pic.webp");
        Files.write(webp, new byte[]{'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'E', 'B', 'P'});
        assertThat(validator.inspectStoredContent(webp, "webp", Files.size(webp))).isEqualTo("image/webp");

        Path gz = tempDir.resolve("archive.gz");
        Files.write(gz, new byte[]{0x1F, (byte) 0x8B, 0x08, 0x00});
        assertThat(validator.inspectStoredContent(gz, "gz", Files.size(gz))).isEqualTo("application/gzip");

        Path json = tempDir.resolve("data.json");
        Files.writeString(json, "{\"ok\":true}");
        assertThat(validator.inspectStoredContent(json, "json", Files.size(json))).isEqualTo("application/json");

        Path elf = tempDir.resolve("elf.txt");
        Files.write(elf, new byte[]{0x7F, 'E', 'L', 'F', 0x02});
        assertThatThrownBy(() -> validator.inspectStoredContent(elf, "txt", Files.size(elf)))
                .isInstanceOf(BadRequestException.class);

        Path shebang = tempDir.resolve("script.txt");
        Files.writeString(shebang, "#!/bin/sh\necho hi\n");
        assertThatThrownBy(() -> validator.inspectStoredContent(shebang, "txt", Files.size(shebang)))
                .isInstanceOf(BadRequestException.class);

        String longName = "a".repeat(260) + ".txt";
        assertThat(validator.sanitizeFilename(longName)).hasSize(255).endsWith(".txt");
    }

    @Test
    void rejectsZipWithExcessEntriesOrZipSlipOrExcessiveUncompressedSize() throws Exception {
        Path tooManyEntries = tempDir.resolve("many.zip");
        writeZip(tooManyEntries, 6, 10, "file-");
        assertThatThrownBy(() -> validator.inspectStoredContent(tooManyEntries, "zip", Files.size(tooManyEntries)))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("maximum entry limit");

        Path zipSlip = tempDir.resolve("slip.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipSlip))) {
            zos.putNextEntry(new ZipEntry("../../escape.txt"));
            zos.write("bad".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        assertThatThrownBy(() -> validator.inspectStoredContent(zipSlip, "zip", Files.size(zipSlip)))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("unsafe entry path");

        Path oversizedUncompressed = tempDir.resolve("big.zip");
        writeZip(oversizedUncompressed, 2, 7000, "entry-");
        assertThatThrownBy(() -> validator.inspectStoredContent(
                oversizedUncompressed, "zip", Files.size(oversizedUncompressed)))
                .isInstanceOf(PayloadTooLargeException.class)
                .hasMessageContaining("File size not supported");
    }

    private void writeZip(Path path, int entries, int bytesPerEntry, String prefix) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            byte[] data = new byte[bytesPerEntry];
            for (int i = 0; i < entries; i++) {
                zos.putNextEntry(new ZipEntry(prefix + i + ".txt"));
                zos.write(data);
                zos.closeEntry();
            }
        }
        Files.write(path, baos.toByteArray());
    }
}
