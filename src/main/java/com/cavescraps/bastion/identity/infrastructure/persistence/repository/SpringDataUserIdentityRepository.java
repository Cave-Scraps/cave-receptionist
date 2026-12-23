package com.cavescraps.bastion.identity.infrastructure.persistence.repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import com.cavescraps.bastion.identity.api.enums.IdentityProvider;
import com.cavescraps.bastion.identity.infrastructure.persistence.entity.UserIdentityJpaEntity;

public interface SpringDataUserIdentityRepository extends JpaRepository<UserIdentityJpaEntity, UUID> {

    Optional<UserIdentityJpaEntity> findByTenantIdAndProviderAndIdentifier(
            String tenantId,
            IdentityProvider provider,
            String identifier
    );

    List<UserIdentityJpaEntity> findAllByTenantIdAndIdentifierAndVerifiedTrue(
            String tenantId,
            String identifier
    );

    List<UserIdentityJpaEntity> findAllByUserId(UUID userId);
}