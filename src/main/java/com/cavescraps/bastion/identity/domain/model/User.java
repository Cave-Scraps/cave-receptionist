package com.cavescraps.bastion.identity.domain.model;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import com.cavescraps.bastion.identity.api.enums.UserStatus;
import com.cavescraps.bastion.identity.domain.exception.UserAccountInactiveException;

public class User {

    private final UUID id;
    private final String tenantId;
    private String displayName;
    private String email;
    private String phoneNumber;
    private UserStatus status;
    private final Set<String> roles;
    private final Instant createdAt;
    private Instant updatedAt;

    private User(
            UUID id,
            String tenantId,
            String displayName,
            String email,
            String phoneNumber,
            UserStatus status,
            Set<String> roles,
            Instant createdAt,
            Instant updatedAt
    ) {
        this.id = Objects.requireNonNull(id, "id must not be null");
        this.tenantId = normalizeTenantId(tenantId);
        this.displayName = sanitizeDisplayName(displayName);
        this.email = sanitizeEmail(email);
        this.phoneNumber = sanitizePhoneNumber(phoneNumber);
        this.status = Objects.requireNonNull(status, "status must not be null");
        this.roles = normalizeRoles(roles);
        this.createdAt = Objects.requireNonNull(createdAt, "createdAt must not be null");
        this.updatedAt = Objects.requireNonNull(updatedAt, "updatedAt must not be null");
    }

    public static User createNew(
            String tenantId,
            String displayName,
            Set<String> initialRoles,
            Instant now
    ) {
        return createNew(tenantId, displayName, null, null, initialRoles, now);
    }

    public static User createNew(
            String tenantId,
            String displayName,
            String email,
            String phoneNumber,
            Set<String> initialRoles,
            Instant now
    ) {
        Instant timestamp = Objects.requireNonNull(now, "now must not be null");
        Set<String> effectiveRoles = (initialRoles == null || initialRoles.isEmpty())
                ? Set.of("USER")
                : initialRoles;
        return new User(
                UUID.randomUUID(),
                tenantId,
                displayName,
                email,
                phoneNumber,
                UserStatus.ACTIVE,
                effectiveRoles,
                timestamp,
                timestamp
        );
    }

    public static User rehydrate(
            UUID id,
            String tenantId,
            String displayName,
            UserStatus status,
            Set<String> roles,
            Instant createdAt,
            Instant updatedAt
    ) {
        return rehydrate(id, tenantId, displayName, null, null, status, roles, createdAt, updatedAt);
    }

    public static User rehydrate(
            UUID id,
            String tenantId,
            String displayName,
            String email,
            String phoneNumber,
            UserStatus status,
            Set<String> roles,
            Instant createdAt,
            Instant updatedAt
    ) {
        return new User(
                id,
                tenantId,
                displayName,
                email,
                phoneNumber,
                status,
                roles,
                createdAt,
                updatedAt
        );
    }

    public void ensureCanAuthenticate() {
        if (!status.canAuthenticate()) {
            throw new UserAccountInactiveException(id, status);
        }
    }

    public void updateDisplayName(String newDisplayName, Instant now) {
        this.displayName = sanitizeDisplayName(newDisplayName);
        this.updatedAt = Objects.requireNonNull(now, "now must not be null");
    }

    public void updatePhoneNumber(String newPhoneNumber, Instant now) {
        this.phoneNumber = sanitizePhoneNumber(newPhoneNumber);
        this.updatedAt = Objects.requireNonNull(now, "now must not be null");
    }

    public void lock(Instant now) {
        transitionStatus(UserStatus.LOCKED, now);
    }

    public void disable(Instant now) {
        transitionStatus(UserStatus.DISABLED, now);
    }

    public void activate(Instant now) {
        transitionStatus(UserStatus.ACTIVE, now);
    }

    public void grantRole(String role, Instant now) {
        String normalizedRole = normalizeRole(role);
        Instant timestamp = Objects.requireNonNull(now, "now must not be null");
        if (this.roles.add(normalizedRole)) {
            this.updatedAt = timestamp;
        }
    }

    private void transitionStatus(UserStatus targetStatus, Instant now) {
        Objects.requireNonNull(targetStatus, "targetStatus must not be null");
        Instant timestamp = Objects.requireNonNull(now, "now must not be null");
        if (this.status != targetStatus) {
            this.status = targetStatus;
            this.updatedAt = timestamp;
        }
    }

    private static String normalizeTenantId(String tenantId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String trimmed = tenantId.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        return trimmed;
    }

    private static String sanitizeDisplayName(String displayName) {
        if (displayName == null) {
            return null;
        }
        String trimmed = displayName.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static String sanitizeEmail(String email) {
        if (email == null) {
            return null;
        }
        String normalized = email.trim().toLowerCase(Locale.ROOT);
        return normalized.isEmpty() ? null : normalized;
    }

    private static String sanitizePhoneNumber(String phoneNumber) {
        if (phoneNumber == null) {
            return null;
        }
        String trimmed = phoneNumber.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static Set<String> normalizeRoles(Set<String> rawRoles) {
        Set<String> result = new LinkedHashSet<>();
        if (rawRoles != null) {
            for (String role : rawRoles) {
                if (role != null && !role.isBlank()) {
                    result.add(normalizeRole(role));
                }
            }
        }
        return result;
    }

    private static String normalizeRole(String role) {
        if (role == null || role.isBlank()) {
            throw new IllegalArgumentException("role must not be blank");
        }
        return role.trim().toUpperCase();
    }

    public UUID getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getEmail() {
        return email;
    }

    public String getPhoneNumber() {
        return phoneNumber;
    }

    public UserStatus getStatus() {
        return status;
    }

    public Set<String> getRoles() {
        return Collections.unmodifiableSet(roles);
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}