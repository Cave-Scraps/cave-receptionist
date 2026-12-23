package com.cavescraps.bastion.auth.domain.exception;

import java.util.Objects;

public class DuplicateAccountException extends RuntimeException {

    private final String tenantId;

    public DuplicateAccountException(String tenantId, String message) {
        super(message);
        this.tenantId = normalizeTenantId(tenantId);
    }

    public DuplicateAccountException(String tenantId, String message, Throwable cause) {
        super(message, cause);
        this.tenantId = normalizeTenantId(tenantId);
    }

    public String getTenantId() {
        return tenantId;
    }

    private static String normalizeTenantId(String tenantId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String trimmed = tenantId.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        return trimmed;
    }
}