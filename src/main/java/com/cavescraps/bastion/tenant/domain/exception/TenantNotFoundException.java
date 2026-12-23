package com.cavescraps.bastion.tenant.domain.exception;

import java.util.Objects;

public class TenantNotFoundException extends RuntimeException {

    private final String tenantId;
    private final String appId;

    public TenantNotFoundException(String tenantId, String message) {
        this(tenantId, null, message, null);
    }

    public TenantNotFoundException(String tenantId, String appId, String message) {
        this(tenantId, appId, message, null);
    }

    public TenantNotFoundException(String tenantId, String appId, String message, Throwable cause) {
        super(message, cause);
        this.tenantId = normalizeRequired(tenantId, "tenantId");
        this.appId = normalizeOptional(appId);
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getAppId() {
        return appId;
    }

    private static String normalizeRequired(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }

    private static String normalizeOptional(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}