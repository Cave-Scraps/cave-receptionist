package com.cavescraps.bastion.auth.api.dto;

import java.util.Objects;

public record LogoutCommand(
        String tenantId,
        String appId,
        String refreshToken
) {

    public LogoutCommand {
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

        Objects.requireNonNull(refreshToken, "refreshToken must not be null");
        String trimmedToken = refreshToken.trim();
        if (trimmedToken.isEmpty()) {
            throw new IllegalArgumentException("refreshToken must not be blank");
        }
        refreshToken = trimmedToken;
    }
}