package com.cavescraps.bastion.identity.api.dto;

import java.util.Objects;
import java.util.UUID;

public record UpdateUserProfileCommand(
        String tenantId,
        UUID userId,
        String displayName,
        String phoneNumber
) {

    public UpdateUserProfileCommand {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        tenantId = tenantId.trim();
        if (tenantId.isEmpty()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        Objects.requireNonNull(userId, "userId must not be null");
        if (displayName == null && phoneNumber == null) {
            throw new IllegalArgumentException("At least one editable profile field is required");
        }
    }
}
