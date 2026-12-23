package com.cavescraps.bastion.auth.api.dto;

import java.util.Objects;

public record LoginCommand(
        String tenantId,
        String appId,
        String identifier,
        String password,
        String deviceId,
        String clientIp
) {

    public LoginCommand {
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

        Objects.requireNonNull(identifier, "identifier must not be null");
        String trimmedIdentifier = identifier.trim();
        if (trimmedIdentifier.isEmpty()) {
            throw new IllegalArgumentException("identifier must not be blank");
        }
        identifier = trimmedIdentifier;

        Objects.requireNonNull(password, "password must not be null");
        if (password.isEmpty()) {
            throw new IllegalArgumentException("password must not be blank");
        }

        deviceId = normalizeOptional(deviceId);
        clientIp = normalizeOptional(clientIp);
    }

    public LoginCommand(String tenantId, String appId, String identifier, String password) {
        this(tenantId, appId, identifier, password, null, null);
    }

    private static String normalizeOptional(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}