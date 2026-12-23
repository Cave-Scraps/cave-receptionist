package com.cavescraps.bastion.tenant.api.dto;

import java.util.List;
import java.util.Objects;
import java.util.Set;

public record TenantContextDto(
        String tenantId,
        String appId,
        boolean active,
        Set<String> allowedAuthMethods,
        List<String> allowedOrigins,
        String rateLimitTier
) {

    public TenantContextDto {
        tenantId = requireNonBlank(tenantId, "tenantId");
        appId = requireNonBlank(appId, "appId");
        allowedAuthMethods = (allowedAuthMethods == null) ? Set.of() : Set.copyOf(allowedAuthMethods);
        allowedOrigins = (allowedOrigins == null) ? List.of() : List.copyOf(allowedOrigins);
        rateLimitTier = (rateLimitTier == null || rateLimitTier.isBlank())
                ? "STANDARD"
                : rateLimitTier.trim().toUpperCase();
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