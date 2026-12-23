package com.cavescraps.bastion.tenant.domain.model;

import java.util.List;
import java.util.Objects;
import java.util.Set;

public record TenantAppConfig(
        String tenantId,
        String appId,
        boolean active,
        Set<String> allowedAuthMethods,
        List<String> allowedOrigins,
        String rateLimitTier
) {

    public TenantAppConfig {
        tenantId = requireNonBlank(tenantId, "tenantId");
        appId = requireNonBlank(appId, "appId");

        allowedAuthMethods = (allowedAuthMethods == null || allowedAuthMethods.isEmpty())
                ? Set.of("PASSWORD")
                : allowedAuthMethods.stream()
                        .filter(Objects::nonNull)
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .map(String::toUpperCase)
                        .collect(java.util.stream.Collectors.collectingAndThen(
                                java.util.stream.Collectors.toUnmodifiableSet(),
                                set -> set.isEmpty() ? Set.of("PASSWORD") : set
                        ));

        allowedOrigins = (allowedOrigins == null)
                ? List.of()
                : allowedOrigins.stream()
                        .filter(Objects::nonNull)
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .toList();

        rateLimitTier = (rateLimitTier == null || rateLimitTier.isBlank())
                ? "STANDARD"
                : rateLimitTier.trim().toUpperCase();
    }

    public boolean supportsAuthMethod(String method) {
        if (!active || method == null || method.isBlank()) {
            return false;
        }
        return allowedAuthMethods.contains(method.trim().toUpperCase());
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