package com.cavescraps.bastion.audit.domain.model;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record AuditRecord(
        UUID eventId,
        String tenantId,
        String appId,
        String userId,
        String clientIp,
        String userAgent,
        String correlationId,
        AuditActionType actionType,
        AuditOutcome outcome,
        String detail,
        Instant occurredAt
) {

    public AuditRecord {
        eventId = (eventId == null) ? UUID.randomUUID() : eventId;
        tenantId = requireNonBlank(tenantId, "tenantId");
        appId = requireNonBlank(appId, "appId");
        userId = normalizeNullable(userId);
        clientIp = normalizeNullable(clientIp);
        userAgent = normalizeNullable(userAgent);
        correlationId = normalizeNullable(correlationId);
        actionType = Objects.requireNonNull(actionType, "actionType must not be null");
        outcome = Objects.requireNonNull(outcome, "outcome must not be null");
        detail = normalizeNullable(detail);
        occurredAt = Objects.requireNonNull(occurredAt, "occurredAt must not be null");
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