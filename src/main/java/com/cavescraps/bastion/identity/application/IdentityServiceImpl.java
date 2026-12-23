package com.cavescraps.bastion.identity.application;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.cavescraps.bastion.identity.api.IdentityFacade;
import com.cavescraps.bastion.identity.api.dto.LinkIdentityCommand;
import com.cavescraps.bastion.identity.api.dto.ProvisionUserCommand;
import com.cavescraps.bastion.identity.api.dto.UpdateUserProfileCommand;
import com.cavescraps.bastion.identity.api.dto.UserProfileDto;
import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.identity.api.enums.IdentityProvider;
import com.cavescraps.bastion.identity.domain.exception.IdentityAlreadyLinkedException;
import com.cavescraps.bastion.identity.domain.exception.UserNotFoundException;
import com.cavescraps.bastion.identity.domain.model.User;
import com.cavescraps.bastion.identity.domain.model.UserIdentity;
import com.cavescraps.bastion.identity.domain.service.IdentifierNormalizer;
import com.cavescraps.bastion.identity.infrastructure.persistence.entity.UserIdentityJpaEntity;
import com.cavescraps.bastion.identity.infrastructure.persistence.entity.UserJpaEntity;
import com.cavescraps.bastion.identity.infrastructure.persistence.mapper.IdentityPersistenceMapper;
import com.cavescraps.bastion.identity.infrastructure.persistence.repository.SpringDataUserIdentityRepository;
import com.cavescraps.bastion.identity.infrastructure.persistence.repository.SpringDataUserRepository;

@Service
public class IdentityServiceImpl implements IdentityFacade {

    private final IdentifierNormalizer identifierNormalizer;
    private final SpringDataUserRepository userRepository;
    private final SpringDataUserIdentityRepository identityRepository;
    private final IdentityPersistenceMapper mapper;
    private final Clock clock;

    public IdentityServiceImpl(
            IdentifierNormalizer identifierNormalizer,
            SpringDataUserRepository userRepository,
            SpringDataUserIdentityRepository identityRepository,
            IdentityPersistenceMapper mapper,
            Clock clock
    ) {
        this.identifierNormalizer = Objects.requireNonNull(identifierNormalizer, "identifierNormalizer must not be null");
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.identityRepository = Objects.requireNonNull(identityRepository, "identityRepository must not be null");
        this.mapper = Objects.requireNonNull(mapper, "mapper must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @Override
    @Transactional
    public UserPrincipalDto resolveOrProvision(ProvisionUserCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String normalizedIdentifier = identifierNormalizer.normalize(command.provider(), command.rawIdentifier());
        Instant now = Instant.now(clock);

        Optional<UserIdentityJpaEntity> existingIdentity = identityRepository
                .findByTenantIdAndProviderAndIdentifier(command.tenantId(), command.provider(), normalizedIdentifier);

        if (existingIdentity.isPresent()) {
            User user = loadUserOrThrow(existingIdentity.get().getUserId(), command.tenantId());
            user.ensureCanAuthenticate();
            return mapper.toPrincipalDto(user);
        }

        User targetUser = findVerifiedCandidateUser(command.tenantId(), normalizedIdentifier)
                .orElseGet(() -> createAndSaveUser(command, now));

        targetUser.ensureCanAuthenticate();

        UserIdentity newIdentity = UserIdentity.createNew(
                targetUser.getId(),
                command.provider(),
                normalizedIdentifier,
                command.secretHash(),
                command.verified(),
                now
        );

        try {
            identityRepository.saveAndFlush(mapper.toJpaEntity(newIdentity, command.tenantId()));
        } catch (DataIntegrityViolationException ex) {
            UserIdentityJpaEntity raced = identityRepository
                    .findByTenantIdAndProviderAndIdentifier(command.tenantId(), command.provider(), normalizedIdentifier)
                    .orElseThrow(() -> ex);
            User racedUser = loadUserOrThrow(raced.getUserId(), command.tenantId());
            racedUser.ensureCanAuthenticate();
            return mapper.toPrincipalDto(racedUser);
        }

        return mapper.toPrincipalDto(targetUser);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<CredentialRecord> findCredential(
            String tenantId,
            IdentityProvider provider,
            String rawIdentifier
    ) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(provider, "provider must not be null");
        String normalizedIdentifier = identifierNormalizer.normalize(provider, rawIdentifier);

        return identityRepository
                .findByTenantIdAndProviderAndIdentifier(tenantId, provider, normalizedIdentifier)
                .flatMap(identityEntity -> userRepository.findByIdAndTenantId(identityEntity.getUserId(), tenantId)
                        .map(userEntity -> {
                            User user = mapper.toDomain(userEntity);
                            UserIdentity identity = mapper.toDomain(identityEntity);
                            return new CredentialRecord(
                                    mapper.toPrincipalDto(user),
                                    identity.getProvider(),
                                    identity.getNormalizedIdentifier(),
                                    identity.getSecretHash(),
                                    identity.isVerified()
                            );
                        }));
    }

    @Override
    @Transactional
    public UserPrincipalDto linkIdentity(LinkIdentityCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String normalizedIdentifier = identifierNormalizer.normalize(command.provider(), command.rawIdentifier());
        Instant now = Instant.now(clock);

        User user = loadUserOrThrow(command.userId(), command.tenantId());
        user.ensureCanAuthenticate();

        Optional<UserIdentityJpaEntity> conflict = identityRepository
                .findByTenantIdAndProviderAndIdentifier(command.tenantId(), command.provider(), normalizedIdentifier);

        if (conflict.isPresent()) {
            throw new IdentityAlreadyLinkedException(command.provider(), normalizedIdentifier);
        }

        UserIdentity identity = UserIdentity.createNew(
                user.getId(),
                command.provider(),
                normalizedIdentifier,
                command.secretHash(),
                command.verified(),
                now
        );

        try {
            identityRepository.saveAndFlush(mapper.toJpaEntity(identity, command.tenantId()));
        } catch (DataIntegrityViolationException ex) {
            throw new IdentityAlreadyLinkedException(command.provider(), normalizedIdentifier, ex);
        }

        return mapper.toPrincipalDto(user);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<UserPrincipalDto> findPrincipalById(String tenantId, UUID userId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");

        return userRepository.findByIdAndTenantId(userId, tenantId)
                .map(mapper::toDomain)
                .map(mapper::toPrincipalDto);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<UserProfileDto> findProfileById(String tenantId, UUID userId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");

        return userRepository.findByIdAndTenantId(userId, tenantId)
                .map(mapper::toDomain)
                .map(user -> {
                    user.ensureCanAuthenticate();
                    return user;
                })
                .map(mapper::toUserProfileDto);
    }

    @Override
    @Transactional
    public UserProfileDto updateProfile(UpdateUserProfileCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        User user = loadUserOrThrow(command.userId(), command.tenantId());
        user.ensureCanAuthenticate();
        Instant now = Instant.now(clock);

        if (command.displayName() != null) {
            user.updateDisplayName(command.displayName(), now);
        }
        if (command.phoneNumber() != null) {
            String phoneNumber = command.phoneNumber().isBlank()
                    ? null
                    : identifierNormalizer.normalize(IdentityProvider.PHONE_OTP, command.phoneNumber());
            user.updatePhoneNumber(phoneNumber, now);
        }

        UserJpaEntity saved = userRepository.save(mapper.toJpaEntity(user));
        return mapper.toUserProfileDto(mapper.toDomain(saved));
    }

    @Override
    @Transactional
    public void recordLoginSuccess(
            String tenantId,
            IdentityProvider provider,
            String rawIdentifier
    ) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(provider, "provider must not be null");
        String normalizedIdentifier = identifierNormalizer.normalize(provider, rawIdentifier);
        Instant now = Instant.now(clock);

        identityRepository.findByTenantIdAndProviderAndIdentifier(tenantId, provider, normalizedIdentifier)
                .ifPresent(entity -> {
                    UserIdentity identity = mapper.toDomain(entity);
                    identity.recordUsage(now);
                    identityRepository.save(mapper.toJpaEntity(identity, tenantId));
                });
    }

    private Optional<User> findVerifiedCandidateUser(String tenantId, String normalizedIdentifier) {
        List<UserIdentityJpaEntity> verifiedMatches = identityRepository
                .findAllByTenantIdAndIdentifierAndVerifiedTrue(tenantId, normalizedIdentifier);
        if (verifiedMatches.isEmpty()) {
            return Optional.empty();
        }
        UUID candidateUserId = verifiedMatches.get(0).getUserId();
        return userRepository.findByIdAndTenantId(candidateUserId, tenantId)
                .map(mapper::toDomain);
    }

    private User createAndSaveUser(ProvisionUserCommand command, Instant now) {
        String email = command.email();
        if (email == null && command.provider().isEmailChannel()) {
            email = command.rawIdentifier();
        }
        if (email != null) {
            email = identifierNormalizer.normalizeEmail(email);
        }

        String phoneNumber = command.phoneNumber();
        if (phoneNumber == null && command.provider().isPhoneChannel()) {
            phoneNumber = command.rawIdentifier();
        }
        if (phoneNumber != null) {
            phoneNumber = identifierNormalizer.normalize(IdentityProvider.PHONE_OTP, phoneNumber);
        }

        User newUser = User.createNew(
                command.tenantId(),
                command.displayName(),
                email,
                phoneNumber,
                command.initialRoles(),
                now
        );
        UserJpaEntity saved = userRepository.save(mapper.toJpaEntity(newUser));
        return mapper.toDomain(saved);
    }

    private User loadUserOrThrow(UUID userId, String tenantId) {
        return userRepository.findByIdAndTenantId(userId, tenantId)
                .map(mapper::toDomain)
                .orElseThrow(() -> new UserNotFoundException(
                        "User not found for id " + userId + " in tenant " + tenantId
                ));
    }
}