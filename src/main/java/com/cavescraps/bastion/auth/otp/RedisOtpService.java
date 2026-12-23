package com.cavescraps.bastion.auth.otp;

import com.cavescraps.bastion.auth.domain.exception.AuthenticationFailedException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Objects;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

@Service
public class RedisOtpService {

    private static final Duration OTP_TTL = Duration.ofMinutes(5);
    private static final Duration COOLDOWN_TTL = Duration.ofSeconds(45);
    private static final int MAX_ATTEMPTS = 5;

    private final StringRedisTemplate redisTemplate;
    private final OtpSender otpSender;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    public RedisOtpService(StringRedisTemplate redisTemplate, OtpSender otpSender, Clock clock) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.otpSender = Objects.requireNonNull(otpSender, "otpSender must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public void sendOtp(String tenantId, String appId, String destination, String purpose) {
        String normalizedTenant = normalize(tenantId, "tenantId");
        String normalizedAppId = normalize(appId, "appId");
        String normalizedDest = normalize(destination, "destination").toLowerCase();
        String normalizedPurpose = normalize(purpose, "purpose").toUpperCase();

        String cooldownKey = cooldownKey(normalizedTenant, normalizedAppId, normalizedPurpose, normalizedDest);
        if (Boolean.TRUE.equals(redisTemplate.hasKey(cooldownKey))) {
            throw new AuthenticationFailedException("OTP recently sent; please wait before requesting another code");
        }

        String code = String.format("%06d", secureRandom.nextInt(1_000_000));
        String codeKey = codeKey(normalizedTenant, normalizedAppId, normalizedPurpose, normalizedDest);
        String attemptsKey = attemptsKey(normalizedTenant, normalizedAppId, normalizedPurpose, normalizedDest);

        redisTemplate.opsForValue().set(codeKey, sha256(code), OTP_TTL);
        redisTemplate.opsForValue().set(attemptsKey, "0", OTP_TTL);
        redisTemplate.opsForValue().set(cooldownKey, "1", COOLDOWN_TTL);

        otpSender.sendOtp(normalizedTenant, normalizedDest, code, normalizedPurpose);
    }

    public void verifyOtp(String tenantId, String appId, String destination, String purpose, String code) {
        String normalizedTenant = normalize(tenantId, "tenantId");
        String normalizedAppId = normalize(appId, "appId");
        String normalizedDest = normalize(destination, "destination").toLowerCase();
        String normalizedPurpose = normalize(purpose, "purpose").toUpperCase();

        if (code == null || code.isBlank()) {
            throw new AuthenticationFailedException("OTP code is required");
        }

        String codeKey = codeKey(normalizedTenant, normalizedAppId, normalizedPurpose, normalizedDest);
        String attemptsKey = attemptsKey(normalizedTenant, normalizedAppId, normalizedPurpose, normalizedDest);

        String expectedHash = redisTemplate.opsForValue().get(codeKey);
        if (expectedHash == null) {
            throw new AuthenticationFailedException("OTP code is invalid or expired");
        }

        Long attempts = redisTemplate.opsForValue().increment(attemptsKey);
        if (attempts != null && attempts == 1L) {
            redisTemplate.expire(attemptsKey, OTP_TTL);
        }
        if (attempts != null && attempts > MAX_ATTEMPTS) {
            redisTemplate.delete(codeKey);
            throw new AuthenticationFailedException("Maximum OTP verification attempts exceeded");
        }

        if (!MessageDigest.isEqual(
                expectedHash.getBytes(StandardCharsets.UTF_8),
                sha256(code.trim()).getBytes(StandardCharsets.UTF_8)
        )) {
            throw new AuthenticationFailedException("Invalid OTP code");
        }

        redisTemplate.delete(codeKey);
        redisTemplate.delete(attemptsKey);
    }

    private String codeKey(String tenantId, String appId, String purpose, String destination) {
        return "bastion:otp:" + tenantId + ":" + sha256(appId) + ":" + purpose + ":" + sha256(destination);
    }

    private String attemptsKey(String tenantId, String appId, String purpose, String destination) {
        return "bastion:otp:attempts:" + tenantId + ":" + sha256(appId) + ":" + purpose + ":" + sha256(destination);
    }

    private String cooldownKey(String tenantId, String appId, String purpose, String destination) {
        return "bastion:otp:cooldown:" + tenantId + ":" + sha256(appId) + ":" + purpose + ":" + sha256(destination);
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String normalize(String value, String field) {
        Objects.requireNonNull(value, field + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return trimmed;
    }
}