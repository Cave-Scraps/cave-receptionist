package com.cavescraps.bastion.identity.infrastructure.persistence.entity;

import java.time.Instant;
import java.util.UUID;

import com.cavescraps.bastion.identity.api.enums.IdentityProvider;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

@Entity
@Table(
        name = "user_identities",
        uniqueConstraints = {
            @UniqueConstraint(
                    name = "uk_user_identities_tenant_provider_identifier",
                    columnNames = {"tenant_id", "provider", "identifier"}
            )
        },
        indexes = {
            @Index(name = "idx_user_identities_user_id", columnList = "user_id"),
            @Index(name = "idx_user_identities_tenant_identifier", columnList = "tenant_id, identifier")
        }
)
public class UserIdentityJpaEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "user_id", nullable = false, updatable = false)
    private UUID userId;

    @Column(name = "tenant_id", nullable = false, length = 100)
    private String tenantId;

    @Enumerated(EnumType.STRING)
    @Column(name = "provider", nullable = false, length = 32)
    private IdentityProvider provider;

    @Column(name = "identifier", nullable = false, length = 320)
    private String identifier;

    @Column(name = "secret_hash", length = 255)
    private String secretHash;

    @Column(name = "verified", nullable = false)
    private boolean verified;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    protected UserIdentityJpaEntity() {
    }

    public UserIdentityJpaEntity(
            UUID id,
            UUID userId,
            String tenantId,
            IdentityProvider provider,
            String identifier,
            String secretHash,
            boolean verified,
            Instant createdAt,
            Instant lastUsedAt
    ) {
        this.id = id;
        this.userId = userId;
        this.tenantId = tenantId;
        this.provider = provider;
        this.identifier = identifier;
        this.secretHash = secretHash;
        this.verified = verified;
        this.createdAt = createdAt;
        this.lastUsedAt = lastUsedAt;
    }

    public UUID getId() {
        return id;
    }

    public UUID getUserId() {
        return userId;
    }

    public String getTenantId() {
        return tenantId;
    }

    public IdentityProvider getProvider() {
        return provider;
    }

    public String getIdentifier() {
        return identifier;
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