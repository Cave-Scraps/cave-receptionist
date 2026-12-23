package com.cavescraps.bastion.identity.api.dto;

import java.util.Objects;
import java.util.UUID;

public record UserProfileDto(
        UUID userId,
        String tenantId,
        String displayName,
        String email,
        String phoneNumber
) {

    public UserProfileDto {
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
    }
}
