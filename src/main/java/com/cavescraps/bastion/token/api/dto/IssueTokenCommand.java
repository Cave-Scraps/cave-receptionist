package com.cavescraps.bastion.token.api.dto;

import java.util.Objects;
import java.util.Set;
import java.util.UUID;

public record IssueTokenCommand(
        UUID userId,
        String tenantId,
        String appId,
        Set<String> roles,
        String deviceId,
        String clientIp
) {

    public IssueTokenCommand {
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String trimmedTenant = tenantId.trim();
        if (trimmedTenant.isEmpty()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        tenantId = trimmedTenant;
        Objects.requireNonNull(appId, "appId must not be null");
        String trimmedAppId = appId.trim();
        if (trimmedAppId.isEmpty()) {
            throw new IllegalArgumentException("appId must not be blank");
        }
        appId = trimmedAppId;
        roles = (roles == null) ? Set.of() : Set.copyOf(roles);
        deviceId = normalizeOptional(deviceId);
        clientIp = normalizeOptional(clientIp);
    }

    public IssueTokenCommand(UUID userId, String tenantId, String appId, Set<String> roles) {
        this(userId, tenantId, appId, roles, null, null);
    }

    private static String normalizeOptional(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}