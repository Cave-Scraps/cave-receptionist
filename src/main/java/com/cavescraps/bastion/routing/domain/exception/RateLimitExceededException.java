package com.cavescraps.bastion.routing.domain.exception;

import java.time.Duration;
import java.util.Objects;

public class RateLimitExceededException extends RuntimeException {

    private final String key;
    private final Duration retryAfter;

    public RateLimitExceededException(String key, Duration retryAfter) {
        this(key, retryAfter, "Rate limit exceeded for key: " + normalizeKey(key), null);
    }

    public RateLimitExceededException(String key, Duration retryAfter, String message) {
        this(key, retryAfter, message, null);
    }

    public RateLimitExceededException(String key, Duration retryAfter, String message, Throwable cause) {
        super(message, cause);
        this.key = normalizeKey(key);
        this.retryAfter = (retryAfter == null || retryAfter.isNegative()) ? Duration.ZERO : retryAfter;
    }

    public String getKey() {
        return key;
    }

    public Duration getRetryAfter() {
        return retryAfter;
    }

    private static String normalizeKey(String key) {
        Objects.requireNonNull(key, "key must not be null");
        String trimmed = key.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("key must not be blank");
        }
        return trimmed;
    }
}