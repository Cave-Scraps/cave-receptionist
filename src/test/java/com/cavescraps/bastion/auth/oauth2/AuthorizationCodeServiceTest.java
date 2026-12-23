package com.cavescraps.bastion.auth.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.identity.api.enums.UserStatus;
import com.cavescraps.bastion.token.api.TokenFacade;
import com.cavescraps.bastion.token.api.dto.IssueTokenCommand;
import com.cavescraps.bastion.token.api.dto.TokenPairResponse;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import static org.mockito.Mockito.mock;

class AuthorizationCodeServiceTest {

    private static final String VERIFIER = "p4s5o8bS7wRz1Y8d3nq6xV2mK9hF0cL4aJ7tU1eG5iQ";
    private static final String REDIRECT_URI = "https://core.freestep.app/api/customer/callback";
    private static final String CLIENT_ID = "freestep-core";

    private TokenFacade tokenFacade;
    private OAuthClientRegistryService oauthClientRegistryService;
    private AuthorizationCodeService service;

    @BeforeEach
    void setUp() {
        tokenFacade = mock(TokenFacade.class);
        oauthClientRegistryService = mock(OAuthClientRegistryService.class);
        when(oauthClientRegistryService.requireEnabledClient(CLIENT_ID))
                .thenReturn(new OAuthClientDetails(CLIENT_ID, REDIRECT_URI, "default", "freestep"));
        when(tokenFacade.issueTokens(any(IssueTokenCommand.class)))
                .thenReturn(TokenPairResponse.bearer("access", 900, "refresh"));
        service = new AuthorizationCodeService(
                oauthClientRegistryService,
                tokenFacade,
                Clock.fixed(Instant.parse("2026-12-13T00:00:00Z"), ZoneOffset.UTC)
        );
    }

    @Test
    void issuesTokensOnlyAfterValidPkceCodeRedemption() {
        UserPrincipalDto principal = new UserPrincipalDto(
                UUID.randomUUID(),
                "default",
                "FreeStep customer",
                Set.of("USER"),
                UserStatus.ACTIVE
        );
        String challenge = BastionOAuthClientChallenge.fromVerifier(VERIFIER);
        String code = service.issueCode(CLIENT_ID, principal, challenge);

        TokenPairResponse result = service.redeemCode(CLIENT_ID, code, REDIRECT_URI, VERIFIER);

        assertEquals("access", result.accessToken());
        verify(tokenFacade).issueTokens(any(IssueTokenCommand.class));
        assertThrows(
                ResponseStatusException.class,
                () -> service.redeemCode(CLIENT_ID, code, REDIRECT_URI, VERIFIER)
        );
    }

    @Test
    void rejectsWrongVerifierAndConsumesCode() {
        UserPrincipalDto principal = new UserPrincipalDto(
                UUID.randomUUID(),
                "default",
                null,
                Set.of("USER"),
                UserStatus.ACTIVE
        );
        String code = service.issueCode(
                CLIENT_ID, principal, BastionOAuthClientChallenge.fromVerifier(VERIFIER));

        ResponseStatusException error = assertThrows(
                ResponseStatusException.class,
                () -> service.redeemCode(CLIENT_ID, code, REDIRECT_URI, "A".repeat(43))
        );

        assertEquals(HttpStatus.BAD_REQUEST, error.getStatusCode());
        verifyNoInteractions(tokenFacade);
    }

    @Test
    void rejectsNonS256AuthorizationRequests() {
        assertThrows(
                ResponseStatusException.class,
                () -> service.validateAuthorizationRequest(
                        CLIENT_ID,
                        REDIRECT_URI,
                        "code",
                        "A".repeat(43),
                        "plain"
                )
        );
    }

    @Test
    void doesNotIssueCodeForInactivePrincipal() {
        UserPrincipalDto principal = new UserPrincipalDto(
                UUID.randomUUID(),
                "default",
                null,
                Set.of("USER"),
                UserStatus.DISABLED
        );

        assertThrows(
                ResponseStatusException.class,
                () -> service.issueCode(
                        CLIENT_ID, principal, BastionOAuthClientChallenge.fromVerifier(VERIFIER))
        );
        verifyNoInteractions(tokenFacade);
    }

    @Test
    void usesTheOAuthClientSpecificTenantAndAppWhenIssuingTokens() {
        String otherClientId = "partner-app";
        String otherRedirect = "https://partner.example.com/oauth/callback";
        when(oauthClientRegistryService.requireEnabledClient(otherClientId))
                .thenReturn(new OAuthClientDetails(otherClientId, otherRedirect, "partner-tenant", "partner"));
        UserPrincipalDto principal = new UserPrincipalDto(
                UUID.randomUUID(),
                "partner-tenant",
                null,
                Set.of("USER"),
                UserStatus.ACTIVE
        );
        String code = service.issueCode(
                otherClientId, principal, BastionOAuthClientChallenge.fromVerifier(VERIFIER));

        service.redeemCode(otherClientId, code, otherRedirect, VERIFIER);

        org.mockito.ArgumentCaptor<IssueTokenCommand> command =
                org.mockito.ArgumentCaptor.forClass(IssueTokenCommand.class);
        verify(tokenFacade).issueTokens(command.capture());
        assertEquals("partner-tenant", command.getValue().tenantId());
        assertEquals("partner", command.getValue().appId());
    }

    private static final class BastionOAuthClientChallenge {
        private static String fromVerifier(String verifier) {
            try {
                byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                        .digest(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
            } catch (java.security.NoSuchAlgorithmException ex) {
                throw new IllegalStateException(ex);
            }
        }
    }
}
