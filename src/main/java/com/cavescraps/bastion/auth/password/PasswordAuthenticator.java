package com.cavescraps.bastion.auth.password;

import com.cavescraps.bastion.auth.domain.exception.AuthenticationFailedException;
import java.util.Objects;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class PasswordAuthenticator {

    private final PasswordEncoder passwordEncoder;

    public PasswordAuthenticator(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = Objects.requireNonNull(passwordEncoder, "passwordEncoder must not be null");
    }

    public void verify(String rawPassword, String encodedPasswordHash) {
        if (rawPassword == null || rawPassword.isEmpty()) {
            throw new AuthenticationFailedException("Password must not be empty");
        }
        if (encodedPasswordHash == null || encodedPasswordHash.isBlank()) {
            throw new AuthenticationFailedException("No password credential configured for account");
        }
        if (!passwordEncoder.matches(rawPassword, encodedPasswordHash)) {
            throw new AuthenticationFailedException("Invalid credentials");
        }
    }

    public String hash(String rawPassword) {
        if (rawPassword == null || rawPassword.isEmpty()) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        return passwordEncoder.encode(rawPassword);
    }
}