package com.securityscan.security;

import com.securityscan.common.ApiErrorResponse;
import com.securityscan.common.CorrelationIdFilter;
import com.securityscan.config.AppProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class RateLimitingFilter extends OncePerRequestFilter {

    private static final long WINDOW_MS = 60_000L;
    private static final int MAX_BUCKETS = 10_000;

    private final AppProperties properties;
    private final ObjectMapper objectMapper;
    private final Map<String, WindowCounter> buckets = new ConcurrentHashMap<>();

    public RateLimitingFilter(AppProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        String method = request.getMethod();

        int limit = -1;
        String bucketKey = null;

        if (HttpMethod.POST.matches(method)
                && ("/api/v1/auth/login".equals(path) || "/api/v1/auth/register".equals(path))) {
            limit = properties.getSecurity().getRateLimit().getAuthRequestsPerMinute();
            bucketKey = "auth:" + resolveClientIp(request);
        } else if (HttpMethod.POST.matches(method) && "/api/v1/files".equals(path)) {
            limit = properties.getSecurity().getRateLimit().getUploadRequestsPerMinute();
            bucketKey = "upload:" + resolveSubjectOrIp(request);
        }

        if (limit > 0 && !tryConsume(bucketKey, limit)) {
            String correlationId = MDC.get(CorrelationIdFilter.MDC_KEY);
            ApiErrorResponse error = ApiErrorResponse.of(
                    HttpStatus.TOO_MANY_REQUESTS.value(),
                    "RATE_LIMIT_EXCEEDED",
                    "Too many requests; please wait and try again",
                    path,
                    correlationId
            );
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            objectMapper.writeValue(response.getWriter(), error);
            return;
        }

        filterChain.doFilter(request, response);
    }

    private boolean tryConsume(String key, int limit) {
        if (buckets.size() > MAX_BUCKETS) {
            long cutoff = System.currentTimeMillis() - WINDOW_MS;
            buckets.entrySet().removeIf(entry -> entry.getValue().windowStartMs < cutoff);
        }
        long now = System.currentTimeMillis();
        WindowCounter counter = buckets.compute(key, (k, existing) -> {
            if (existing == null || now - existing.windowStartMs >= WINDOW_MS) {
                return new WindowCounter(now);
            }
            return existing;
        });
        return counter.count.incrementAndGet() <= limit;
    }

    private String resolveSubjectOrIp(HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getPrincipal() instanceof AuthenticatedUser user) {
            return user.userId().toString();
        }
        return resolveClientIp(request);
    }

    private String resolveClientIp(HttpServletRequest request) {
        String remoteAddr = request.getRemoteAddr();
        return remoteAddr != null ? remoteAddr : "unknown";
    }

    private static final class WindowCounter {
        final long windowStartMs;
        final AtomicInteger count = new AtomicInteger(0);

        WindowCounter(long windowStartMs) {
            this.windowStartMs = windowStartMs;
        }
    }
}
