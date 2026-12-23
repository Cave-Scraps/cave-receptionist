package com.cavescraps.bastion.token.api.dto;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

public record TokenClaimsDto(
        UUID tokenId,
        UUID userId,
        String tenantId,
        String appId,
        Set<String> roles,
        Instant issuedAt,
        Instant expiresAt
) {

    public TokenClaimsDto {
        Objects.requireNonNull(tokenId, "tokenId must not be null");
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
        Objects.requireNonNull(issuedAt, "issuedAt must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    }
}