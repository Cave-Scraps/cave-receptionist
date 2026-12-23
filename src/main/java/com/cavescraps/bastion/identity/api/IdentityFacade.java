package com.cavescraps.bastion.identity.api;

import java.util.Optional;
import java.util.UUID;

import com.cavescraps.bastion.identity.api.dto.LinkIdentityCommand;
import com.cavescraps.bastion.identity.api.dto.ProvisionUserCommand;
import com.cavescraps.bastion.identity.api.dto.UpdateUserProfileCommand;
import com.cavescraps.bastion.identity.api.dto.UserProfileDto;
import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.identity.api.enums.IdentityProvider;

public interface IdentityFacade {

    /**
     * Resolves an existing user by tenant, provider, and raw identifier, or provisions a new user
     * and initial identity when none exists.
     */
    UserPrincipalDto resolveOrProvision(ProvisionUserCommand command);

    /**
     * Looks up a user principal and its stored credential hash (when password-based) for verification.
     */
    Optional<CredentialRecord> findCredential(
            String tenantId,
            IdentityProvider provider,
            String rawIdentifier
    );

    /**
     * Links an additional login provider/identifier to an existing user within the same tenant.
     */
    UserPrincipalDto linkIdentity(LinkIdentityCommand command);

    /**
     * Fetches the canonical principal for a known user ID and tenant.
     */
    Optional<UserPrincipalDto> findPrincipalById(String tenantId, UUID userId);

    /**
     * Fetches contact and display details for a user in the specified tenant.
     */
    Optional<UserProfileDto> findProfileById(String tenantId, UUID userId);

    /**
     * Updates editable profile fields without changing the user's login identity.
     */
    UserProfileDto updateProfile(UpdateUserProfileCommand command);

    /**
     * Records a successful authentication event on the matched identity.
     */
    void recordLoginSuccess(
            String tenantId,
            IdentityProvider provider,
            String rawIdentifier
    );

    /**
     * Lightweight read projection returned to auth strategies for credential checks.
     */
    record CredentialRecord(
            UserPrincipalDto principal,
            IdentityProvider provider,
            String normalizedIdentifier,
            String secretHash,
            boolean verified
    ) {
    }
}