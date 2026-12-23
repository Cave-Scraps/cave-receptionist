package com.cavescraps.bastion.token.api.dto;

import java.util.Objects;

public record RefreshTokenCommand(
        String refreshToken,
        String tenantId,
        String appId,
        String deviceId,
        String clientIp
) {

    public RefreshTokenCommand {
        Objects.requireNonNull(refreshToken, "refreshToken must not be null");
        String trimmedToken = refreshToken.trim();
        if (trimmedToken.isEmpty()) {
            throw new IllegalArgumentException("refreshToken must not be blank");
        }
        refreshToken = trimmedToken;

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

        deviceId = normalizeOptional(deviceId);
        clientIp = normalizeOptional(clientIp);
    }

    public RefreshTokenCommand(String refreshToken, String tenantId, String appId) {
        this(refreshToken, tenantId, appId, null, null);
    }

    private static String normalizeOptional(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}