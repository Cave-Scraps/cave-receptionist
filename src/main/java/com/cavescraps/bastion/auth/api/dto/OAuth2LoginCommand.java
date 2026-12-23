package com.cavescraps.bastion.auth.api.dto;

import java.util.Objects;

public record OAuth2LoginCommand(
        String tenantId,
        String appId,
        String idToken,
        String authorizationCode
) {
    public OAuth2LoginCommand {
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

        boolean hasIdToken = idToken != null && !idToken.isBlank();
        boolean hasCode = authorizationCode != null && !authorizationCode.isBlank();
        if (!hasIdToken && !hasCode) {
            throw new IllegalArgumentException("Either idToken or authorizationCode must be provided");
        }
        idToken = hasIdToken ? idToken.trim() : null;
        authorizationCode = hasCode ? authorizationCode.trim() : null;
    }
}