package com.cavescraps.bastion.routing.application;

import com.cavescraps.bastion.routing.api.dto.RateLimitDecisionDto;
import com.cavescraps.bastion.routing.domain.exception.RateLimitExceededException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

@Service
public class RedisRateLimiterService {

    private final StringRedisTemplate redisTemplate;
    private final Clock clock;

    public RedisRateLimiterService(StringRedisTemplate redisTemplate, Clock clock) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public RateLimitDecisionDto checkQuota(
            String tenantId,
            String appId,
            String routeId,
            String clientKey,
            int maxRequests,
            Duration windowDuration
    ) {
        String normalizedTenant = normalizeRequired(tenantId, "tenantId");
        String normalizedApp = normalizeRequired(appId, "appId");
        String normalizedRoute = normalizeRequired(routeId, "routeId");
        String normalizedClient = normalizeRequired(clientKey, "clientKey");

        if (maxRequests < 1) {
            throw new IllegalArgumentException("maxRequests must be at least 1");
        }
        Duration effectiveWindow = (windowDuration == null || windowDuration.isZero() || windowDuration.isNegative())
                ? Duration.ofMinutes(1)
                : windowDuration;

        long windowSeconds = Math.max(1L, effectiveWindow.toSeconds());
        long epochSeconds = Instant.now(clock).getEpochSecond();
        long windowIndex = epochSeconds / windowSeconds;
        long secondsIntoWindow = epochSeconds % windowSeconds;
        Duration retryAfter = Duration.ofSeconds(Math.max(1L, windowSeconds - secondsIntoWindow));

        String key = "bastion:rl:" + normalizedTenant + ":" + normalizedApp + ":" + normalizedRoute + ":" + normalizedClient + ":" + windowIndex;

        Long count = redisTemplate.opsForValue().increment(key);
        if (count != null && count == 1L) {
            redisTemplate.expire(key, Duration.ofSeconds(windowSeconds + 1L));
        }

        long currentCount = (count == null) ? 1L : count;
        if (currentCount > maxRequests) {
            throw new RateLimitExceededException(
                    key,
                    retryAfter,
                    "Rate limit of " + maxRequests + " requests per " + windowSeconds + "s exceeded for " + normalizedClient
            );
        }

        long remaining = Math.max(0L, maxRequests - currentCount);
        return new RateLimitDecisionDto(true, remaining, maxRequests, Duration.ZERO);
    }

    private static String normalizeRequired(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }
}