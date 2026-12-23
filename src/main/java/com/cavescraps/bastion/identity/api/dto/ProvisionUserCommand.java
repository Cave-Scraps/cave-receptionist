package com.cavescraps.bastion.identity.api.dto;

import java.util.Objects;
import java.util.Set;

import com.cavescraps.bastion.identity.api.enums.IdentityProvider;

public record ProvisionUserCommand(
        String tenantId,
        IdentityProvider provider,
        String rawIdentifier,
        String secretHash,
        boolean verified,
        String displayName,
        String email,
        String phoneNumber,
        Set<String> initialRoles
) {

    public ProvisionUserCommand {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        if (tenantId.isBlank()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        Objects.requireNonNull(provider, "provider must not be null");
        Objects.requireNonNull(rawIdentifier, "rawIdentifier must not be null");
        if (rawIdentifier.isBlank()) {
            throw new IllegalArgumentException("rawIdentifier must not be blank");
        }
        displayName = normalizeOptional(displayName);
        email = normalizeOptional(email);
        phoneNumber = normalizeOptional(phoneNumber);
        initialRoles = (initialRoles == null) ? Set.of() : Set.copyOf(initialRoles);
    }

    public ProvisionUserCommand(
            String tenantId,
            IdentityProvider provider,
            String rawIdentifier,
            String secretHash,
            boolean verified,
            String displayName,
            Set<String> initialRoles
    ) {
        this(tenantId, provider, rawIdentifier, secretHash, verified, displayName, null, null, initialRoles);
    }

    private static String normalizeOptional(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}