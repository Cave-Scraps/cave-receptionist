package com.cavescraps.bastion.identity.domain.service;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

import com.cavescraps.bastion.identity.api.enums.IdentityProvider;

public class IdentifierNormalizer {

    private static final Pattern EMAIL_PATTERN =
            Pattern.compile("^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$");
    private static final Pattern E164_PATTERN =
            Pattern.compile("^\\+[1-9][0-9]{6,14}$");
    private static final Pattern TEN_DIGIT_DIGITS_ONLY =
            Pattern.compile("^[6-9][0-9]{9}$");

    private final String defaultCountryCallingCode;

    public IdentifierNormalizer() {
        this("+91");
    }

    public IdentifierNormalizer(String defaultCountryCallingCode) {
        Objects.requireNonNull(defaultCountryCallingCode, "defaultCountryCallingCode must not be null");
        String normalizedCode = defaultCountryCallingCode.trim();
        if (!normalizedCode.startsWith("+")) {
            normalizedCode = "+" + normalizedCode;
        }
        if (!normalizedCode.matches("^\\+[1-9][0-9]{0,3}$")) {
            throw new IllegalArgumentException("Invalid default country calling code: " + defaultCountryCallingCode);
        }
        this.defaultCountryCallingCode = normalizedCode;
    }

    public String normalize(IdentityProvider provider, String rawIdentifier) {
        Objects.requireNonNull(provider, "provider must not be null");
        if (rawIdentifier == null || rawIdentifier.isBlank()) {
            throw new IllegalArgumentException("Identifier must not be blank");
        }

        return switch (provider.getChannel()) {
            case EMAIL -> normalizeEmail(rawIdentifier);
            case PHONE -> normalizePhone(rawIdentifier);
            case OAUTH -> normalizeSubject(rawIdentifier);
        };
    }

    public String normalizeEmail(String rawEmail) {
        if (rawEmail == null || rawEmail.isBlank()) {
            throw new IllegalArgumentException("Email must not be blank");
        }
        String normalized = rawEmail.trim().toLowerCase(Locale.ROOT);
        if (!EMAIL_PATTERN.matcher(normalized).matches()) {
            throw new IllegalArgumentException("Invalid email format: " + rawEmail);
        }
        return normalized;
    }

    public String normalizePhone(String rawPhone) {
        if (rawPhone == null || rawPhone.isBlank()) {
            throw new IllegalArgumentException("Phone number must not be blank");
        }

        String cleaned = rawPhone.trim().replaceAll("[\\s\\-().]", "");
        if (cleaned.startsWith("00")) {
            cleaned = "+" + cleaned.substring(2);
        }

        if (TEN_DIGIT_DIGITS_ONLY.matcher(cleaned).matches()) {
            cleaned = defaultCountryCallingCode + cleaned;
        }

        if (!E164_PATTERN.matcher(cleaned).matches()) {
            throw new IllegalArgumentException("Phone number must be valid E.164 format: " + rawPhone);
        }
        return cleaned;
    }

    public String normalizeSubject(String rawSubject) {
        if (rawSubject == null || rawSubject.isBlank()) {
            throw new IllegalArgumentException("OAuth subject identifier must not be blank");
        }
        return rawSubject.trim();
    }
}