package com.cavescraps.bastion.identity.api.dto;

import java.util.Objects;
import java.util.UUID;

import com.cavescraps.bastion.identity.api.enums.IdentityProvider;

public record LinkIdentityCommand(
        UUID userId,
        String tenantId,
        IdentityProvider provider,
        String rawIdentifier,
        String secretHash,
        boolean verified
) {

    public LinkIdentityCommand {
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        if (tenantId.isBlank()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        Objects.requireNonNull(provider, "provider must not be null");
        Objects.requireNonNull(rawIdentifier, "rawIdentifier must not be null");
        if (rawIdentifier.isBlank()) {
            throw new IllegalArgumentException("rawIdentifier must not be blank");
        }
    }
}