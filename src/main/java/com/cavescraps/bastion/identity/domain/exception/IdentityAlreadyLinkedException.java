package com.cavescraps.bastion.identity.domain.exception;

import com.cavescraps.bastion.identity.api.enums.IdentityProvider;

public class IdentityAlreadyLinkedException extends RuntimeException {

    private final IdentityProvider provider;
    private final String normalizedIdentifier;

    public IdentityAlreadyLinkedException(IdentityProvider provider, String normalizedIdentifier) {
        super("Identity already linked for provider " + provider + " and identifier " + normalizedIdentifier);
        this.provider = provider;
        this.normalizedIdentifier = normalizedIdentifier;
    }

    public IdentityAlreadyLinkedException(
            IdentityProvider provider,
            String normalizedIdentifier,
            Throwable cause
    ) {
        super("Identity already linked for provider " + provider + " and identifier " + normalizedIdentifier, cause);
        this.provider = provider;
        this.normalizedIdentifier = normalizedIdentifier;
    }

    public IdentityProvider getProvider() {
        return provider;
    }

    public String getNormalizedIdentifier() {
        return normalizedIdentifier;
    }
}