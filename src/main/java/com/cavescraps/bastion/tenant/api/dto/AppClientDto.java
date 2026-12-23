package com.cavescraps.bastion.tenant.api.dto;

import java.util.Objects;
import java.util.Set;

public record AppClientDto(
        String appId,
        String tenantId,
        String name,
        boolean active,
        Set<String> allowedAuthMethods
) {

    public AppClientDto {
        appId = requireNonBlank(appId, "appId");
        tenantId = requireNonBlank(tenantId, "tenantId");
        name = (name == null || name.isBlank()) ? appId : name.trim();
        allowedAuthMethods = (allowedAuthMethods == null) ? Set.of() : Set.copyOf(allowedAuthMethods);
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