package com.cavescraps.bastion.token.domain.model;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import com.cavescraps.bastion.token.domain.exception.InvalidTokenException;
import com.cavescraps.bastion.token.domain.exception.TokenExpiredException;

public class TokenClaims {

    private final UUID tokenId;
    private final UUID userId;
    private final String tenantId;
    private final String appId;
    private final Set<String> roles;
    private final Instant issuedAt;
    private final Instant expiresAt;

    public TokenClaims(
            UUID tokenId,
            UUID userId,
            String tenantId,
            String appId,
            Set<String> roles,
            Instant issuedAt,
            Instant expiresAt
    ) {
        this.tokenId = Objects.requireNonNull(tokenId, "tokenId must not be null");
        this.userId = Objects.requireNonNull(userId, "userId must not be null");
        this.tenantId = normalizeTenantId(tenantId);
        this.appId = normalizeAppId(appId);
        this.roles = normalizeRoles(roles);
        this.issuedAt = Objects.requireNonNull(issuedAt, "issuedAt must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");

        if (expiresAt.isBefore(issuedAt) || expiresAt.equals(issuedAt)) {
            throw new IllegalArgumentException("expiresAt must be strictly after issuedAt");
        }
    }

    public void validateActiveAt(Instant now) {
        Objects.requireNonNull(now, "now must not be null");
        if (issuedAt.isAfter(now)) {
            throw new InvalidTokenException("Token is not yet valid");
        }
        if (!expiresAt.isAfter(now)) {
            throw new TokenExpiredException("Token has expired", expiresAt);
        }
    }

    public boolean hasRole(String role) {
        if (role == null || role.isBlank()) {
            return false;
        }
        return roles.contains(role.trim().toUpperCase());
    }

    private static String normalizeTenantId(String tenantId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String trimmed = tenantId.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        return trimmed;
    }

    private static String normalizeAppId(String appId) {
        Objects.requireNonNull(appId, "appId must not be null");
        String trimmed = appId.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("appId must not be blank");
        }
        return trimmed;
    }

    private static Set<String> normalizeRoles(Set<String> rawRoles) {
        Set<String> normalized = new LinkedHashSet<>();
        if (rawRoles != null) {
            for (String role : rawRoles) {
                if (role != null && !role.isBlank()) {
                    normalized.add(role.trim().toUpperCase());
                }
            }
        }
        return Collections.unmodifiableSet(normalized);
    }

    public UUID getTokenId() {
        return tokenId;
    }

    public UUID getUserId() {
        return userId;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getAppId() {
        return appId;
    }

    public Set<String> getRoles() {
        return roles;
    }

    public Instant getIssuedAt() {
        return issuedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }
}