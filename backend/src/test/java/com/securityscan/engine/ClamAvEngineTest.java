package com.securityscan.engine;

import com.securityscan.config.AppProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClamAvEngineTest {

    @TempDir
    Path tempDir;

    @Test
    void scansCleanAndThreatAndErrorAgainstLocalClamdProtocolServer() throws Exception {
        Path sample = tempDir.resolve("sample.txt");
        Files.writeString(sample, "clean payload");

        try (ServerSocket server = new ServerSocket(0);
             ExecutorService pool = Executors.newCachedThreadPool()) {

            AppProperties props = new AppProperties();
            props.getClamav().setHost("127.0.0.1");
            props.getClamav().setPort(server.getLocalPort());
            props.getClamav().setConnectTimeoutMs(1000);
            props.getClamav().setScanTimeoutMs(2000);

            ClamAvEngine engine = new ClamAvEngine(props);

            // 1. Health check: PING + VERSION
            serveSequence(server, pool, cmd -> switch (cmd) {
                case "zPING" -> "PONG\0";
                case "zVERSION" -> "ClamAV 1.4.2/27481/Sat Dec  5 10:00:00 2026\0";
                default -> "UNKNOWN\0";
            }, 2);

            AntivirusEngine.EngineHealth health = engine.checkHealth();
            assertThat(health.available()).isTrue();
            assertThat(health.engineVersion()).isEqualTo("1.4.2");
            assertThat(health.signatureVersion()).isEqualTo("27481");

            // 2. Clean scan: VERSION + INSTREAM
            serveSequence(server, pool, cmd ->
                    cmd.equals("zVERSION")
                            ? "ClamAV 1.4.2/27481/Sat Dec  5 10:00:00 2026\0"
                            : "stream: OK\0", 2);

            AntivirusEngine.ScanEngineResult clean = engine.scan(sample);
            assertThat(clean.threatDetected()).isFalse();
            assertThat(clean.engineName()).isEqualTo("ClamAV");
            assertThat(clean.signatureVersion()).isEqualTo("27481");

            // 3. Threat detected
            serveSequence(server, pool, cmd ->
                    cmd.equals("zVERSION")
                            ? "ClamAV 1.4.2/27481/Sat Dec  5 10:00:00 2026\0"
                            : "stream: Win.Test.EICAR_HDB-1 FOUND\0", 2);

            AntivirusEngine.ScanEngineResult threat = engine.scan(sample);
            assertThat(threat.threatDetected()).isTrue();
            assertThat(threat.threatName()).isEqualTo("Win.Test.EICAR_HDB-1");

            // 4. Engine error must throw ScanEngineException (never clean!)
            serveSequence(server, pool, cmd ->
                    cmd.equals("zVERSION")
                            ? "ClamAV 1.4.2/27481/Sat Dec  5 10:00:00 2026\0"
                            : "stream: Can't allocate memory ERROR\0", 2);

            assertThatThrownBy(() -> engine.scan(sample))
                    .isInstanceOf(ScanEngineException.class);
        }
    }

    @Test
    void unavailableDaemonThrowsScanEngineExceptionAndReportsDownHealth() {
        AppProperties props = new AppProperties();
        props.getClamav().setHost("127.0.0.1");
        props.getClamav().setPort(1); // closed/unreachable
        props.getClamav().setConnectTimeoutMs(300);

        ClamAvEngine engine = new ClamAvEngine(props);
        assertThat(engine.checkHealth().available()).isFalse();
        assertThatThrownBy(() -> engine.scan(tempDir.resolve("missing.txt")))
                .isInstanceOf(ScanEngineException.class);
    }

    private void serveSequence(
            ServerSocket server,
            ExecutorService pool,
            Function<String, String> responder,
            int connections) {
        pool.submit(() -> {
            for (int i = 0; i < connections; i++) {
                try (Socket client = server.accept();
                     InputStream in = client.getInputStream();
                     OutputStream out = client.getOutputStream()) {
                    String cmd = readUntilNull(in);
                    if ("zINSTREAM".equals(cmd)) {
                        drainInstream(in);
                    }
                    String reply = responder.apply(cmd);
                    out.write(reply.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } catch (IOException ignored) {
                    return;
                }
            }
        });
    }

    private String readUntilNull(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int b;
        while ((b = in.read()) != -1 && b != 0) {
            sb.append((char) b);
        }
        return sb.toString();
    }

    private void drainInstream(InputStream in) throws IOException {
        DataInputStream dis = new DataInputStream(in);
        while (true) {
            int len = dis.readInt();
            if (len == 0) {
                break;
            }
            dis.readNBytes(len);
        }
    }
}
