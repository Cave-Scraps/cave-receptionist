package com.cavescraps.bastion.identity.api.enums;

public enum IdentityProvider {
    EMAIL_PASSWORD(Channel.EMAIL, true),
    PHONE_PASSWORD(Channel.PHONE, true),
    EMAIL_OTP(Channel.EMAIL, false),
    PHONE_OTP(Channel.PHONE, false),
    GOOGLE(Channel.OAUTH, false);

    public enum Channel {
        EMAIL,
        PHONE,
        OAUTH
    }

    private final Channel channel;
    private final boolean passwordBased;

    IdentityProvider(Channel channel, boolean passwordBased) {
        this.channel = channel;
        this.passwordBased = passwordBased;
    }

    public Channel getChannel() {
        return channel;
    }

    public boolean isPasswordBased() {
        return passwordBased;
    }

    public boolean isEmailChannel() {
        return this.channel == Channel.EMAIL;
    }

    public boolean isPhoneChannel() {
        return this.channel == Channel.PHONE;
    }
}