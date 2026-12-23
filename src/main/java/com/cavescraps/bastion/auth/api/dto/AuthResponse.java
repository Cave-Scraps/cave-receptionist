package com.cavescraps.bastion.auth.api.dto;

import com.cavescraps.bastion.token.api.dto.TokenPairResponse;
import java.util.Objects;
import java.util.UUID;

public record AuthResponse(
        String accessToken,
        String tokenType,
        long expiresInSeconds,
        String refreshToken,
        UUID userId,
        String tenantId
) {

    public AuthResponse {
        Objects.requireNonNull(accessToken, "accessToken must not be null");
        String trimmedAccess = accessToken.trim();
        if (trimmedAccess.isEmpty()) {
            throw new IllegalArgumentException("accessToken must not be blank");
        }
        accessToken = trimmedAccess;

        String normalizedType = (tokenType == null || tokenType.isBlank()) ? "Bearer" : tokenType.trim();
        tokenType = normalizedType;

        if (expiresInSeconds <= 0) {
            throw new IllegalArgumentException("expiresInSeconds must be positive");
        }

        Objects.requireNonNull(refreshToken, "refreshToken must not be null");
        String trimmedRefresh = refreshToken.trim();
        if (trimmedRefresh.isEmpty()) {
            throw new IllegalArgumentException("refreshToken must not be blank");
        }
        refreshToken = trimmedRefresh;

        Objects.requireNonNull(userId, "userId must not be null");

        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String trimmedTenant = tenantId.trim();
        if (trimmedTenant.isEmpty()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        tenantId = trimmedTenant;
    }

    public static AuthResponse fromTokenPair(TokenPairResponse tokenPair, UUID userId, String tenantId) {
        Objects.requireNonNull(tokenPair, "tokenPair must not be null");
        return new AuthResponse(
                tokenPair.accessToken(),
                tokenPair.tokenType(),
                tokenPair.expiresInSeconds(),
                tokenPair.refreshToken(),
                userId,
                tenantId
        );
    }
}