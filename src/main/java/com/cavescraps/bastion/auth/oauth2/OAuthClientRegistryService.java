package com.cavescraps.bastion.auth.oauth2;

import java.util.Objects;

import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import com.cavescraps.bastion.auth.oauth2.persistence.OAuthClientJpaEntity;
import com.cavescraps.bastion.auth.oauth2.persistence.OAuthClientRepository;

@Service
public class OAuthClientRegistryService {

    private final OAuthClientRepository oauthClientRepository;
    private final PasswordEncoder passwordEncoder;

    public OAuthClientRegistryService(
            OAuthClientRepository oauthClientRepository,
            PasswordEncoder passwordEncoder
    ) {
        this.oauthClientRepository = Objects.requireNonNull(
                oauthClientRepository, "oauthClientRepository must not be null");
        this.passwordEncoder = Objects.requireNonNull(passwordEncoder, "passwordEncoder must not be null");
    }

    public OAuthClientDetails requireEnabledClient(String clientId) {
        if (clientId == null || clientId.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid OAuth client");
        }
        OAuthClientJpaEntity client = oauthClientRepository
                .findByClientIdAndEnabledTrue(clientId.trim())
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.BAD_REQUEST, "Invalid OAuth client"));
        return new OAuthClientDetails(
                client.getClientId(),
                client.getRedirectUri(),
                client.getTenantId(),
                client.getAppId()
        );
    }

    public boolean authenticateClient(String clientId, String suppliedSecret) {
        if (clientId == null || clientId.isBlank() || suppliedSecret == null || suppliedSecret.isBlank()) {
            return false;
        }
        return oauthClientRepository.findByClientIdAndEnabledTrue(clientId.trim())
                .map(client -> passwordEncoder.matches(suppliedSecret, client.getClientSecretHash()))
                .orElse(false);
    }
}
