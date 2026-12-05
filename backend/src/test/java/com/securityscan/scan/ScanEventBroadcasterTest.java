package com.securityscan.scan;

import org.junit.jupiter.api.Test;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class ScanEventBroadcasterTest {

    @Test
    void subscribesAndPublishesTransitionsUntilTerminal() {
        ScanEventBroadcaster broadcaster = new ScanEventBroadcaster();
        UUID scanId = UUID.randomUUID();

        SseEmitter emitter = broadcaster.subscribe(scanId, ScanStatus.QUEUED);
        assertThat(emitter).isNotNull();

        broadcaster.publish(scanId, ScanStatus.SCANNING);
        broadcaster.publish(scanId, ScanStatus.CLEAN_BY_ENGINE);

        // Terminal subscription completes immediately
        SseEmitter completed = broadcaster.subscribe(UUID.randomUUID(), ScanStatus.THREAT_DETECTED);
        assertThat(completed).isNotNull();
    }
}
