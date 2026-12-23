package com.cavescraps.bastion.token.infrastructure.store;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import com.cavescraps.bastion.token.domain.exception.InvalidTokenException;
import com.cavescraps.bastion.token.domain.exception.TokenExpiredException;
import com.cavescraps.bastion.token.infrastructure.config.TokenProperties;

@Component
public class RefreshTokenStore {

    private static final String FIELD_TENANT_ID = "tenantId";
    private static final String FIELD_APP_ID = "appId";
    private static final String FIELD_USER_ID = "userId";
    private static final String FIELD_FAMILY_ID = "familyId";
    private static final String FIELD_ROLES = "roles";
    private static final String FIELD_STATUS = "status";
    private static final String FIELD_USED_AT = "usedAt";
    private static final String FIELD_EXPIRES_AT = "expiresAt";

    private static final String STATUS_ACTIVE = "ACTIVE";
    private static final String STATUS_USED = "USED";
    private static final String STATUS_REVOKED = "REVOKED";

    private final StringRedisTemplate redisTemplate;
    private final TokenProperties properties;
    private final Clock clock;

    public RefreshTokenStore(
            StringRedisTemplate redisTemplate,
            TokenProperties properties,
            Clock clock
    ) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public void saveNewToken(
            String rawRefreshToken,
            String tenantId,
            String appId,
            UUID userId,
            UUID familyId,
            Set<String> roles,
            Instant expiresAt
    ) {
        Objects.requireNonNull(rawRefreshToken, "rawRefreshToken must not be null");
        String normalizedTenant = requireNonBlankTenant(tenantId);
        String normalizedAppId = requireNonBlankAppId(appId);
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(familyId, "familyId must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");

        Instant now = Instant.now(clock);
        Duration ttl = Duration.between(now, expiresAt);
        if (ttl.isZero() || ttl.isNegative()) {
            throw new IllegalArgumentException("Refresh token expiresAt must be in the future");
        }

        String key = tokenKey(hashToken(rawRefreshToken));
        String serializedRoles = String.join(",", sanitizeRoles(roles));

        redisTemplate.opsForHash().put(key, FIELD_TENANT_ID, normalizedTenant);
        redisTemplate.opsForHash().put(key, FIELD_APP_ID, normalizedAppId);
        redisTemplate.opsForHash().put(key, FIELD_USER_ID, userId.toString());
        redisTemplate.opsForHash().put(key, FIELD_FAMILY_ID, familyId.toString());
        redisTemplate.opsForHash().put(key, FIELD_ROLES, serializedRoles);
        redisTemplate.opsForHash().put(key, FIELD_STATUS, STATUS_ACTIVE);
        redisTemplate.opsForHash().put(key, FIELD_EXPIRES_AT, Long.toString(expiresAt.toEpochMilli()));

        redisTemplate.expire(key, ttl.toMillis(), TimeUnit.MILLISECONDS);
    }

    public StoredRefreshToken consumeForRotation(
            String rawRefreshToken,
            String expectedTenantId,
            String expectedAppId
    ) {
        Objects.requireNonNull(rawRefreshToken, "rawRefreshToken must not be null");
        String normalizedTenant = requireNonBlankTenant(expectedTenantId);
        String normalizedAppId = requireNonBlankAppId(expectedAppId);
        Instant now = Instant.now(clock);

        String hash = hashToken(rawRefreshToken);
        String key = tokenKey(hash);

        Object statusObj = redisTemplate.opsForHash().get(key, FIELD_STATUS);
        if (statusObj == null) {
            throw new InvalidTokenException("Refresh token is invalid or unrecognized");
        }

        String tenantId = getRequiredField(key, FIELD_TENANT_ID);
        if (!tenantId.equals(normalizedTenant)) {
            throw new InvalidTokenException("Refresh token does not belong to tenant " + normalizedTenant);
        }

        String appId = getRequiredField(key, FIELD_APP_ID);
        if (!appId.equals(normalizedAppId)) {
            throw new InvalidTokenException("Refresh token does not belong to app " + normalizedAppId);
        }

        UUID familyId = UUID.fromString(getRequiredField(key, FIELD_FAMILY_ID));
        if (isFamilyRevoked(normalizedTenant, familyId)) {
            throw new InvalidTokenException("Refresh token family has been revoked");
        }

        long expiresAtEpochMs = Long.parseLong(getRequiredField(key, FIELD_EXPIRES_AT));
        Instant expiresAt = Instant.ofEpochMilli(expiresAtEpochMs);
        if (!expiresAt.isAfter(now)) {
            redisTemplate.delete(key);
            throw new TokenExpiredException("Refresh token has expired", expiresAt);
        }

        String status = statusObj.toString();
        if (STATUS_REVOKED.equals(status)) {
            revokeFamily(normalizedTenant, familyId, expiresAt, now);
            throw new InvalidTokenException("Refresh token has been revoked");
        }

        if (STATUS_USED.equals(status)) {
            Object usedAtObj = redisTemplate.opsForHash().get(key, FIELD_USED_AT);
            Instant usedAt = usedAtObj != null
                    ? Instant.ofEpochMilli(Long.parseLong(usedAtObj.toString()))
                    : Instant.EPOCH;
            Duration sinceUsed = Duration.between(usedAt, now);
            if (sinceUsed.compareTo(properties.getReuseGracePeriod()) <= 0) {
                throw new InvalidTokenException("Refresh token rotation is already in progress");
            }
            revokeFamily(normalizedTenant, familyId, expiresAt, now);
            throw new InvalidTokenException("Refresh token reuse detected; token family revoked");
        }

        if (!STATUS_ACTIVE.equals(status)) {
            throw new InvalidTokenException("Refresh token is in an invalid state");
        }

        redisTemplate.opsForHash().put(key, FIELD_STATUS, STATUS_USED);
        redisTemplate.opsForHash().put(key, FIELD_USED_AT, Long.toString(now.toEpochMilli()));

        UUID userId = UUID.fromString(getRequiredField(key, FIELD_USER_ID));
        Set<String> roles = parseRoles(getRequiredField(key, FIELD_ROLES));
        return new StoredRefreshToken(normalizedTenant, appId, userId, familyId, roles, expiresAt);
    }

    public boolean revokeToken(String tenantId, String appId, String rawRefreshToken) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            return false;
        }
        String normalizedTenant = requireNonBlankTenant(tenantId);
        String normalizedAppId = requireNonBlankAppId(appId);
        String key = tokenKey(hashToken(rawRefreshToken));

        Object statusObj = redisTemplate.opsForHash().get(key, FIELD_STATUS);
        if (statusObj == null) {
            return false;
        }

        String storedTenant = getRequiredField(key, FIELD_TENANT_ID);
        if (!storedTenant.equals(normalizedTenant)) {
            throw new InvalidTokenException("Refresh token does not belong to tenant " + normalizedTenant);
        }

        String storedAppId = getRequiredField(key, FIELD_APP_ID);
        if (!storedAppId.equals(normalizedAppId)) {
            throw new InvalidTokenException("Refresh token does not belong to app " + normalizedAppId);
        }
        if (STATUS_REVOKED.equals(statusObj.toString())) {
            return false;
        }

        redisTemplate.opsForHash().put(key, FIELD_STATUS, STATUS_REVOKED);
        String familyRaw = (String) redisTemplate.opsForHash().get(key, FIELD_FAMILY_ID);
        if (familyRaw != null) {
            String expiresRaw = (String) redisTemplate.opsForHash().get(key, FIELD_EXPIRES_AT);
            Instant expiresAt = expiresRaw != null
                    ? Instant.ofEpochMilli(Long.parseLong(expiresRaw))
                    : Instant.now(clock).plus(properties.getRefreshTokenTtl());
            revokeFamily(normalizedTenant, UUID.fromString(familyRaw), expiresAt, Instant.now(clock));
        }
        return true;
    }

    private void revokeFamily(String tenantId, UUID familyId, Instant expiresAt, Instant now) {
        Duration remaining = Duration.between(now, expiresAt);
        if (remaining.isZero() || remaining.isNegative()) {
            return;
        }
        String familyKey = revokedFamilyKey(tenantId, familyId);
        redisTemplate.opsForValue().set(familyKey, "1", remaining.toMillis(), TimeUnit.MILLISECONDS);
    }

    private boolean isFamilyRevoked(String tenantId, UUID familyId) {
        return Boolean.TRUE.equals(redisTemplate.hasKey(revokedFamilyKey(tenantId, familyId)));
    }

    private String tokenKey(String tokenHash) {
        return properties.getRefreshKeyPrefix() + tokenHash;
    }

    private String revokedFamilyKey(String tenantId, UUID familyId) {
        return properties.getRevokedFamilyKeyPrefix() + tenantId + ":" + familyId;
    }

    private String getRequiredField(String key, String field) {
        Object val = redisTemplate.opsForHash().get(key, field);
        if (val == null || val.toString().isBlank()) {
            throw new InvalidTokenException("Refresh token record is incomplete");
        }
        return val.toString();
    }

    private static String requireNonBlankTenant(String tenantId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String trimmed = tenantId.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        return trimmed;
    }

    private static String requireNonBlankAppId(String appId) {
        Objects.requireNonNull(appId, "appId must not be null");
        String trimmed = appId.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("appId must not be blank");
        }
        return trimmed;
    }

    private static Set<String> sanitizeRoles(Set<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return Set.of();
        }
        return roles.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(String::toUpperCase)
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    private static Set<String> parseRoles(String serialized) {
        if (serialized == null || serialized.isBlank()) {
            return Set.of();
        }
        return java.util.Arrays.stream(serialized.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(String::toUpperCase)
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    public static String hashToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashed);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm not available", ex);
        }
    }

    public record StoredRefreshToken(
            String tenantId,
            String appId,
            UUID userId,
            UUID familyId,
            Set<String> roles,
            Instant expiresAt
    ) {
    }
}