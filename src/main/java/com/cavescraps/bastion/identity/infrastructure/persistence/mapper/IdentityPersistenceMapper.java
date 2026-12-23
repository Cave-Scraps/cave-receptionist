package com.cavescraps.bastion.identity.infrastructure.persistence.mapper;

import java.util.Objects;

import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.identity.api.dto.UserProfileDto;
import com.cavescraps.bastion.identity.domain.model.User;
import com.cavescraps.bastion.identity.domain.model.UserIdentity;
import com.cavescraps.bastion.identity.infrastructure.persistence.entity.UserIdentityJpaEntity;
import com.cavescraps.bastion.identity.infrastructure.persistence.entity.UserJpaEntity;

public class IdentityPersistenceMapper {

    public UserJpaEntity toJpaEntity(User user) {
        Objects.requireNonNull(user, "user must not be null");
        return new UserJpaEntity(
                user.getId(),
                user.getTenantId(),
                user.getDisplayName(),
                user.getEmail(),
                user.getPhoneNumber(),
                user.getStatus(),
                user.getRoles(),
                user.getCreatedAt(),
                user.getUpdatedAt()
        );
    }

    public User toDomain(UserJpaEntity entity) {
        Objects.requireNonNull(entity, "entity must not be null");
        return User.rehydrate(
                entity.getId(),
                entity.getTenantId(),
                entity.getDisplayName(),
                entity.getEmail(),
                entity.getPhoneNumber(),
                entity.getStatus(),
                entity.getRoles(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }

    public UserIdentityJpaEntity toJpaEntity(UserIdentity identity, String tenantId) {
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        return new UserIdentityJpaEntity(
                identity.getId(),
                identity.getUserId(),
                tenantId,
                identity.getProvider(),
                identity.getNormalizedIdentifier(),
                identity.getSecretHash(),
                identity.isVerified(),
                identity.getCreatedAt(),
                identity.getLastUsedAt()
        );
    }

    public UserIdentity toDomain(UserIdentityJpaEntity entity) {
        Objects.requireNonNull(entity, "entity must not be null");
        return UserIdentity.rehydrate(
                entity.getId(),
                entity.getUserId(),
                entity.getProvider(),
                entity.getIdentifier(),
                entity.getSecretHash(),
                entity.isVerified(),
                entity.getCreatedAt(),
                entity.getLastUsedAt()
        );
    }

    public UserPrincipalDto toPrincipalDto(User user) {
        Objects.requireNonNull(user, "user must not be null");
        return new UserPrincipalDto(
                user.getId(),
                user.getTenantId(),
                user.getDisplayName(),
                user.getRoles(),
                user.getStatus()
        );
    }

    public UserProfileDto toUserProfileDto(User user) {
        Objects.requireNonNull(user, "user must not be null");
        return new UserProfileDto(
                user.getId(),
                user.getTenantId(),
                user.getDisplayName(),
                user.getEmail(),
                user.getPhoneNumber()
        );
    }
}