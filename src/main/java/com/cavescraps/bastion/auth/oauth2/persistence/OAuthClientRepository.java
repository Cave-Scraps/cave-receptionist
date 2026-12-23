package com.cavescraps.bastion.auth.oauth2.persistence;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

public interface OAuthClientRepository extends JpaRepository<OAuthClientJpaEntity, String> {

    Optional<OAuthClientJpaEntity> findByClientIdAndEnabledTrue(String clientId);
}
