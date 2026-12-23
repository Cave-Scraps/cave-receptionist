package com.cavescraps.bastion.token.infrastructure.config;

import java.time.Duration;
import java.util.Objects;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "bastion.token")
public class TokenProperties {

    private String issuer = "bastion-auth-gateway";
    private String audience = "bastion-platform";
    private Duration accessTokenTtl = Duration.ofMinutes(15);
    private Duration refreshTokenTtl = Duration.ofDays(14);
    private String activeKeyId = "bastion-rs256-key-1";
    private String privateKeyPemLocation;
    private String publicKeyPemLocation;
    private String refreshKeyPrefix = "bastion:refresh:";
    private String revokedFamilyKeyPrefix = "bastion:refresh:revoked-family:";
    private Duration reuseGracePeriod = Duration.ofSeconds(5);

    public TokenProperties() {
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = requireNonBlank(issuer, "issuer");
    }

    public String getAudience() {
        return audience;
    }

    public void setAudience(String audience) {
        this.audience = requireNonBlank(audience, "audience");
    }

    public Duration getAccessTokenTtl() {
        return accessTokenTtl;
    }

    public void setAccessTokenTtl(Duration accessTokenTtl) {
        this.accessTokenTtl = requirePositive(accessTokenTtl, "accessTokenTtl");
    }

    public Duration getRefreshTokenTtl() {
        return refreshTokenTtl;
    }

    public void setRefreshTokenTtl(Duration refreshTokenTtl) {
        this.refreshTokenTtl = requirePositive(refreshTokenTtl, "refreshTokenTtl");
    }

    public String getActiveKeyId() {
        return activeKeyId;
    }

    public void setActiveKeyId(String activeKeyId) {
        this.activeKeyId = requireNonBlank(activeKeyId, "activeKeyId");
    }

    public String getPrivateKeyPemLocation() {
        return privateKeyPemLocation;
    }

    public void setPrivateKeyPemLocation(String privateKeyPemLocation) {
        this.privateKeyPemLocation = normalizeNullable(privateKeyPemLocation);
    }

    public String getPublicKeyPemLocation() {
        return publicKeyPemLocation;
    }

    public void setPublicKeyPemLocation(String publicKeyPemLocation) {
        this.publicKeyPemLocation = normalizeNullable(publicKeyPemLocation);
    }

    public String getRefreshKeyPrefix() {
        return refreshKeyPrefix;
    }

    public void setRefreshKeyPrefix(String refreshKeyPrefix) {
        this.refreshKeyPrefix = requireNonBlank(refreshKeyPrefix, "refreshKeyPrefix");
    }

    public String getRevokedFamilyKeyPrefix() {
        return revokedFamilyKeyPrefix;
    }

    public void setRevokedFamilyKeyPrefix(String revokedFamilyKeyPrefix) {
        this.revokedFamilyKeyPrefix = requireNonBlank(revokedFamilyKeyPrefix, "revokedFamilyKeyPrefix");
    }

    public Duration getReuseGracePeriod() {
        return reuseGracePeriod;
    }

    public void setReuseGracePeriod(Duration reuseGracePeriod) {
        Objects.requireNonNull(reuseGracePeriod, "reuseGracePeriod must not be null");
        if (reuseGracePeriod.isNegative()) {
            throw new IllegalArgumentException("reuseGracePeriod must not be negative");
        }
        this.reuseGracePeriod = reuseGracePeriod;
    }

    private static String requireNonBlank(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }

    private static Duration requirePositive(Duration value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        if (value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException(fieldName + " must be positive");
        }
        return value;
    }

    private static String normalizeNullable(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}