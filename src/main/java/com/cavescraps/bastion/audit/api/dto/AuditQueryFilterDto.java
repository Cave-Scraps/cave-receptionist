package com.cavescraps.bastion.audit.api.dto;

import com.cavescraps.bastion.audit.domain.model.AuditActionType;
import com.cavescraps.bastion.audit.domain.model.AuditOutcome;
import java.time.Instant;
import java.util.Objects;

public record AuditQueryFilterDto(
        String tenantId,
        String appId,
        String userId,
        AuditActionType actionType,
        AuditOutcome outcome,
        Instant from,
        Instant to,
        int limit
) {

    public static final int DEFAULT_LIMIT = 50;
    public static final int MAX_LIMIT = 500;

    public AuditQueryFilterDto {
        tenantId = requireNonBlank(tenantId, "tenantId");
        appId = normalizeNullable(appId);
        userId = normalizeNullable(userId);
        if (from != null && to != null && from.isAfter(to)) {
            throw new IllegalArgumentException("'from' instant must not be after 'to' instant");
        }
        if (limit <= 0) {
            limit = DEFAULT_LIMIT;
        } else if (limit > MAX_LIMIT) {
            limit = MAX_LIMIT;
        }
    }

    public static AuditQueryFilterDto byTenant(String tenantId) {
        return new AuditQueryFilterDto(tenantId, null, null, null, null, null, null, DEFAULT_LIMIT);
    }

    public static AuditQueryFilterDto byTenantAndApp(String tenantId, String appId, int limit) {
        return new AuditQueryFilterDto(tenantId, appId, null, null, null, null, null, limit);
    }

    private static String requireNonBlank(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }

    private static String normalizeNullable(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }
}