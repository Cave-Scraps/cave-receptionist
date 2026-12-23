package com.cavescraps.bastion.routing.api.dto;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

public record DownstreamHeadersDto(
        String userId,
        String tenantId,
        String appId,
        Set<String> roles,
        String correlationId
) {

    public static final String HEADER_USER_ID = "X-User-Id";
    public static final String HEADER_TENANT_ID = "X-Tenant-Id";
    public static final String HEADER_APP_ID = "X-App-Id";
    public static final String HEADER_ROLES = "X-User-Roles";
    public static final String HEADER_CORRELATION_ID = "X-Correlation-Id";

    public DownstreamHeadersDto {
        tenantId = requireNonBlank(tenantId, "tenantId");
        appId = requireNonBlank(appId, "appId");
        userId = (userId == null || userId.isBlank()) ? null : userId.trim();
        roles = (roles == null) ? Set.of() : Set.copyOf(roles);
        correlationId = (correlationId == null || correlationId.isBlank()) ? null : correlationId.trim();
    }

    public Map<String, List<String>> toHeaderMap() {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put(HEADER_TENANT_ID, List.of(tenantId));
        headers.put(HEADER_APP_ID, List.of(appId));
        if (userId != null) {
            headers.put(HEADER_USER_ID, List.of(userId));
        }
        if (!roles.isEmpty()) {
            headers.put(HEADER_ROLES, List.of(String.join(",", roles)));
        }
        if (correlationId != null) {
            headers.put(HEADER_CORRELATION_ID, List.of(correlationId));
        }
        return Map.copyOf(headers);
    }

    private static String requireNonBlank(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }
}