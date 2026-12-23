package com.cavescraps.bastion.identity.domain.model;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

import com.cavescraps.bastion.identity.api.enums.IdentityProvider;

public class UserIdentity {

    private final UUID id;
    private final UUID userId;
    private final IdentityProvider provider;
    private final String normalizedIdentifier;
    private String secretHash;
    private boolean verified;
    private final Instant createdAt;
    private Instant lastUsedAt;

    private UserIdentity(
            UUID id,
            UUID userId,
            IdentityProvider provider,
            String normalizedIdentifier,
            String secretHash,
            boolean verified,
            Instant createdAt,
            Instant lastUsedAt
    ) {
        this.id = Objects.requireNonNull(id, "id must not be null");
        this.userId = Objects.requireNonNull(userId, "userId must not be null");
        this.provider = Objects.requireNonNull(provider, "provider must not be null");
        this.normalizedIdentifier = requireNonBlank(normalizedIdentifier, "normalizedIdentifier");
        this.secretHash = validateSecretHash(provider, secretHash);
        this.verified = verified;
        this.createdAt = Objects.requireNonNull(createdAt, "createdAt must not be null");
        this.lastUsedAt = lastUsedAt;
    }

    public static UserIdentity createNew(
            UUID userId,
            IdentityProvider provider,
            String normalizedIdentifier,
            String secretHash,
            boolean verified,
            Instant now
    ) {
        Instant timestamp = Objects.requireNonNull(now, "now must not be null");
        return new UserIdentity(
                UUID.randomUUID(),
                userId,
                provider,
                normalizedIdentifier,
                secretHash,
                verified,
                timestamp,
                null
        );
    }

    public static UserIdentity rehydrate(
            UUID id,
            UUID userId,
            IdentityProvider provider,
            String normalizedIdentifier,
            String secretHash,
            boolean verified,
            Instant createdAt,
            Instant lastUsedAt
    ) {
        return new UserIdentity(
                id,
                userId,
                provider,
                normalizedIdentifier,
                secretHash,
                verified,
                createdAt,
                lastUsedAt
        );
    }

    public void updateSecretHash(String newSecretHash, Instant now) {
        if (!provider.isPasswordBased()) {
            throw new IllegalStateException("Cannot set password hash for non-password provider: " + provider);
        }
        this.secretHash = requireNonBlank(newSecretHash, "newSecretHash");
        this.lastUsedAt = Objects.requireNonNull(now, "now must not be null");
    }

    public void markVerified(Instant now) {
        Instant timestamp = Objects.requireNonNull(now, "now must not be null");
        if (!this.verified) {
            this.verified = true;
            this.lastUsedAt = timestamp;
        }
    }

    public void recordUsage(Instant now) {
        this.lastUsedAt = Objects.requireNonNull(now, "now must not be null");
    }

    private static String validateSecretHash(IdentityProvider provider, String secretHash) {
        if (provider.isPasswordBased()) {
            return requireNonBlank(secretHash, "secretHash for " + provider);
        }
        if (secretHash != null && !secretHash.isBlank()) {
            throw new IllegalArgumentException("secretHash must be null for non-password provider: " + provider);
        }
        return null;
    }

    private static String requireNonBlank(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }

    public UUID getId() {
        return id;
    }

    public UUID getUserId() {
        return userId;
    }

    public IdentityProvider getProvider() {
        return provider;
    }

    public String getNormalizedIdentifier() {
        return normalizedIdentifier;
    }

    public String getSecretHash() {
        return secretHash;
    }

    public boolean isVerified() {
        return verified;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getLastUsedAt() {
        return lastUsedAt;
    }
}