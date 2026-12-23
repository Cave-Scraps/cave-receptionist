package com.cavescraps.bastion.identity.api.dto;

import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import com.cavescraps.bastion.identity.api.enums.UserStatus;

public record UserPrincipalDto(
        UUID userId,
        String tenantId,
        String displayName,
        Set<String> roles,
        UserStatus status
) {

    public UserPrincipalDto {
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(status, "status must not be null");
        roles = (roles == null) ? Set.of() : Set.copyOf(roles);
    }

    public boolean canAuthenticate() {
        return status.canAuthenticate();
    }
}