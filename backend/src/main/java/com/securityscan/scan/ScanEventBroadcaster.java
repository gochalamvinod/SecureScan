package com.securityscan.scan;

import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

@Component
public class ScanEventBroadcaster {

    private final Map<UUID, List<SseEmitter>> emitters = new ConcurrentHashMap<>();

    public SseEmitter subscribe(UUID scanId, ScanStatus currentStatus) {
        SseEmitter emitter = new SseEmitter(120_000L);
        emitters.computeIfAbsent(scanId, k -> new CopyOnWriteArrayList<>()).add(emitter);

        Runnable cleanup = () -> remove(scanId, emitter);
        emitter.onCompletion(cleanup);
        emitter.onTimeout(cleanup);
        emitter.onError(ex -> cleanup.run());

        try {
            emitter.send(SseEmitter.event()
                    .name("status")
                    .data(Map.of("scanId", scanId.toString(), "status", currentStatus.name())));
            if (currentStatus.isTerminal()) {
                emitter.complete();
            }
        } catch (IOException ex) {
            remove(scanId, emitter);
        }
        return emitter;
    }

    public void publish(UUID scanId, ScanStatus status) {
        List<SseEmitter> list = emitters.get(scanId);
        if (list == null || list.isEmpty()) {
            return;
        }
        for (SseEmitter emitter : list) {
            try {
                emitter.send(SseEmitter.event()
                        .name("status")
                        .data(Map.of("scanId", scanId.toString(), "status", status.name())));
                if (status.isTerminal()) {
                    emitter.complete();
                }
            } catch (IOException ex) {
                remove(scanId, emitter);
            }
        }
    }

    private void remove(UUID scanId, SseEmitter emitter) {
        List<SseEmitter> list = emitters.get(scanId);
        if (list != null) {
            list.remove(emitter);
            if (list.isEmpty()) {
                emitters.remove(scanId);
            }
        }
    }
}
