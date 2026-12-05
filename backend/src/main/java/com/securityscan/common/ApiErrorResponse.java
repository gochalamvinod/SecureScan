package com.securityscan.common;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiErrorResponse(
        Instant timestamp,
        int status,
        String code,
        String message,
        String path,
        String correlationId,
        List<FieldViolation> details
) {
    public record FieldViolation(String field, String message) {}

    public static ApiErrorResponse of(int status, String code, String message, String path, String correlationId) {
        return new ApiErrorResponse(Instant.now(), status, code, message, path, correlationId, null);
    }

    public static ApiErrorResponse of(
            int status, String code, String message, String path, String correlationId, List<FieldViolation> details) {
        return new ApiErrorResponse(Instant.now(), status, code, message, path, correlationId, details);
    }
}
