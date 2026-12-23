package com.cavescraps.bastion.routing.api.dto;

import java.time.Duration;
import java.util.Objects;

public record RateLimitDecisionDto(
        boolean allowed,
        long remainingRequests,
        long limit,
        Duration retryAfter
) {

    public RateLimitDecisionDto {
        if (remainingRequests < 0) {
            throw new IllegalArgumentException("remainingRequests must not be negative");
        }
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be at least 1");
        }
        retryAfter = (retryAfter == null || retryAfter.isNegative()) ? Duration.ZERO : retryAfter;
        Objects.requireNonNull(retryAfter);
    }
}