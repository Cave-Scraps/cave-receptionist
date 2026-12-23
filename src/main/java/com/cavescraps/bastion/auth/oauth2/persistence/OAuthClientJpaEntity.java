package com.cavescraps.bastion.auth.oauth2.persistence;

import java.time.Instant;
import java.util.Objects;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

@Entity
@Table(name = "oauth_clients")
public class OAuthClientJpaEntity {

    @Id
    @Column(name = "client_id", nullable = false, length = 100)
    private String clientId;

    @Column(name = "client_secret_hash", nullable = false, length = 255)
    private String clientSecretHash;

    @Column(name = "redirect_uri", nullable = false, length = 2048)
    private String redirectUri;

    @Column(name = "tenant_id", nullable = false, length = 100)
    private String tenantId;

    @Column(name = "app_id", nullable = false, length = 100)
    private String appId;

    @Column(name = "enabled", nullable = false)
    private boolean enabled;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected OAuthClientJpaEntity() {
    }

    public OAuthClientJpaEntity(
            String clientId,
            String clientSecretHash,
            String redirectUri,
            String tenantId,
            String appId,
            boolean enabled
    ) {
        this.clientId = requireNonBlank(clientId, "clientId");
        this.clientSecretHash = requireNonBlank(clientSecretHash, "clientSecretHash");
        this.redirectUri = requireNonBlank(redirectUri, "redirectUri");
        this.tenantId = requireNonBlank(tenantId, "tenantId");
        this.appId = requireNonBlank(appId, "appId");
        this.enabled = enabled;
    }

    @PrePersist
    protected void onCreate() {
        Instant now = Instant.now();
        createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = Instant.now();
    }

    public String getClientId() {
        return clientId;
    }

    public String getClientSecretHash() {
        return clientSecretHash;
    }

    public String getRedirectUri() {
        return redirectUri;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getAppId() {
        return appId;
    }

    public boolean isEnabled() {
        return enabled;
    }

    private static String requireNonBlank(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String normalized = value.trim();
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return normalized;
    }
}
