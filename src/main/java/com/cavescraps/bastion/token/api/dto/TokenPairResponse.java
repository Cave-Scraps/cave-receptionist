package com.cavescraps.bastion.token.api.dto;

import java.util.Objects;

public record TokenPairResponse(
        String accessToken,
        String tokenType,
        long expiresInSeconds,
        String refreshToken
) {

    public static final String BEARER_TYPE = "Bearer";

    public TokenPairResponse {
        Objects.requireNonNull(accessToken, "accessToken must not be null");
        String trimmedAccess = accessToken.trim();
        if (trimmedAccess.isEmpty()) {
            throw new IllegalArgumentException("accessToken must not be blank");
        }
        accessToken = trimmedAccess;

        String normalizedType = (tokenType == null || tokenType.isBlank())
                ? BEARER_TYPE
                : tokenType.trim();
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
    }

    public static TokenPairResponse bearer(
            String accessToken,
            long expiresInSeconds,
            String refreshToken
    ) {
        return new TokenPairResponse(accessToken, BEARER_TYPE, expiresInSeconds, refreshToken);
    }
}