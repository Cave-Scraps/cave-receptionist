package com.cavescraps.bastion.auth.api.dto;

import java.util.Objects;

public record RegisterCommand(
        String tenantId,
        String appId,
        String email,
        String password,
        String displayName,
        String deviceId,
        String clientIp
) {

    public RegisterCommand {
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

        Objects.requireNonNull(email, "email must not be null");
        String normalizedEmail = email.trim().toLowerCase();
        if (normalizedEmail.isEmpty()) {
            throw new IllegalArgumentException("email must not be blank");
        }
        email = normalizedEmail;

        Objects.requireNonNull(password, "password must not be null");
        if (password.isEmpty()) {
            throw new IllegalArgumentException("password must not be blank");
        }

        displayName = normalizeOptional(displayName);
        deviceId = normalizeOptional(deviceId);
        clientIp = normalizeOptional(clientIp);
    }

    public RegisterCommand(
            String tenantId,
            String appId,
            String email,
            String password,
            String displayName
    ) {
        this(tenantId, appId, email, password, displayName, null, null);
    }

    public RegisterCommand(String tenantId, String appId, String email, String password) {
        this(tenantId, appId, email, password, null, null, null);
    }

    private static String normalizeOptional(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}