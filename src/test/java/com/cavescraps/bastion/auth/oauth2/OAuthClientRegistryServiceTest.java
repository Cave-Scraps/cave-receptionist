package com.cavescraps.bastion.auth.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.cavescraps.bastion.auth.oauth2.persistence.OAuthClientJpaEntity;
import com.cavescraps.bastion.auth.oauth2.persistence.OAuthClientRepository;

class OAuthClientRegistryServiceTest {

    @Test
    void resolvesClientDetailsFromItsDatabaseRecord() {
        OAuthClientRepository repository = mock(OAuthClientRepository.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        OAuthClientJpaEntity entity = new OAuthClientJpaEntity(
                "partner-app",
                "encoded-secret",
                "https://partner.example.com/oauth/callback",
                "partner-tenant",
                "partner",
                true
        );
        when(repository.findByClientIdAndEnabledTrue("partner-app")).thenReturn(Optional.of(entity));
        OAuthClientRegistryService service = new OAuthClientRegistryService(repository, passwordEncoder);

        OAuthClientDetails details = service.requireEnabledClient("partner-app");

        assertEquals("https://partner.example.com/oauth/callback", details.redirectUri());
        assertEquals("partner-tenant", details.tenantId());
        assertEquals("partner", details.appId());
    }

    @Test
    void authenticatesAgainstTheSecretHashForTheRequestedClient() {
        OAuthClientRepository repository = mock(OAuthClientRepository.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        OAuthClientJpaEntity entity = new OAuthClientJpaEntity(
                "partner-app",
                "encoded-secret",
                "https://partner.example.com/oauth/callback",
                "partner-tenant",
                "partner",
                true
        );
        when(repository.findByClientIdAndEnabledTrue("partner-app")).thenReturn(Optional.of(entity));
        when(passwordEncoder.matches("raw-secret", "encoded-secret")).thenReturn(true);
        OAuthClientRegistryService service = new OAuthClientRegistryService(repository, passwordEncoder);

        assertTrue(service.authenticateClient("partner-app", "raw-secret"));

        verify(passwordEncoder).matches("raw-secret", "encoded-secret");
    }
}
