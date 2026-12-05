package com.securityscan.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);

    private final AuditEventRepository repository;
    private final ObjectMapper objectMapper;

    public AuditService(AuditEventRepository repository, ObjectMapper objectMapper) {
        this.repository = repository;
        this.objectMapper = objectMapper;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(UUID actorId, String eventType, UUID resourceId, Map<String, Object> details) {
        try {
            String json = (details == null || details.isEmpty())
                    ? "{}"
                    : objectMapper.writeValueAsString(details);
            repository.save(new AuditEvent(actorId, eventType, resourceId, Instant.now(), json));
        } catch (Exception ex) {
            log.warn("Failed to persist audit event type={} resourceId={}", eventType, resourceId, ex);
        }
    }
}
