package com.cavescraps.bastion.identity.api.enums;

public enum UserStatus {
    ACTIVE(true),
    LOCKED(false),
    DISABLED(false);

    private final boolean authenticationAllowed;

    UserStatus(boolean authenticationAllowed) {
        this.authenticationAllowed = authenticationAllowed;
    }

    public boolean canAuthenticate() {
        return authenticationAllowed;
    }
}