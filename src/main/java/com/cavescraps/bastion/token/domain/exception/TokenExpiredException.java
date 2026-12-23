package com.cavescraps.bastion.token.domain.exception;

import java.time.Instant;

public class TokenExpiredException extends RuntimeException {

    private final Instant expiredAt;

    public TokenExpiredException(String message) {
        super(message);
        this.expiredAt = null;
    }

    public TokenExpiredException(String message, Instant expiredAt) {
        super(message);
        this.expiredAt = expiredAt;
    }

    public TokenExpiredException(String message, Instant expiredAt, Throwable cause) {
        super(message, cause);
        this.expiredAt = expiredAt;
    }

    public Instant getExpiredAt() {
        return expiredAt;
    }
}