package com.cavescraps.bastion.auth.api.dto;

import java.util.Objects;

public record OtpRequestCommand(
        String tenantId,
        String appId,
        String destination,
        String purpose
) {
    public OtpRequestCommand {
        tenantId = requireNonBlank(tenantId, "tenantId");
        appId = requireNonBlank(appId, "appId");
        destination = requireNonBlank(destination, "destination");
        purpose = (purpose == null || purpose.isBlank()) ? "LOGIN" : purpose.trim().toUpperCase();
    }

    private static String requireNonBlank(String value, String field) {
        Objects.requireNonNull(value, field + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return trimmed;
    }
}