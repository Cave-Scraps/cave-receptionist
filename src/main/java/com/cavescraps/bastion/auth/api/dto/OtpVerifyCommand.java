package com.cavescraps.bastion.auth.api.dto;

import java.util.Objects;

public record OtpVerifyCommand(
        String tenantId,
        String appId,
        String destination,
        String code,
        String purpose
) {
    public OtpVerifyCommand {
        tenantId = requireNonBlank(tenantId, "tenantId");
        appId = requireNonBlank(appId, "appId");
        destination = requireNonBlank(destination, "destination");
        code = requireNonBlank(code, "code");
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