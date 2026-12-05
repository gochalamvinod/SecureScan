package com.securityscan.admin;

import java.time.Instant;
import java.util.UUID;

public record AuditEventResponse(
        UUID id,
        UUID actorId,
        String eventType,
        UUID resourceId,
        Instant createdAt,
        String details
) {
}
