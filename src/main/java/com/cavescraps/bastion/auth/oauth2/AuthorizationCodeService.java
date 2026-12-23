package com.cavescraps.bastion.auth.oauth2;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.token.api.TokenFacade;
import com.cavescraps.bastion.token.api.dto.IssueTokenCommand;
import com.cavescraps.bastion.token.api.dto.TokenPairResponse;

@Service
public class AuthorizationCodeService {

    private static final Duration CODE_TTL = Duration.ofMinutes(2);

    private final OAuthClientRegistryService oauthClientRegistryService;
    private final TokenFacade tokenFacade;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, AuthorizationCodeGrant> grants = new ConcurrentHashMap<>();

    public AuthorizationCodeService(
            OAuthClientRegistryService oauthClientRegistryService,
            TokenFacade tokenFacade,
            Clock clock
    ) {
        this.oauthClientRegistryService = Objects.requireNonNull(
                oauthClientRegistryService, "oauthClientRegistryService must not be null");
        this.tokenFacade = Objects.requireNonNull(tokenFacade, "tokenFacade must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public String getTenantId(String clientId) {
        return oauthClientRegistryService.requireEnabledClient(clientId).tenantId();
    }

    public String getAppId(String clientId) {
        return oauthClientRegistryService.requireEnabledClient(clientId).appId();
    }

    public void validateAuthorizationRequest(
            String requestedClientId,
            String requestedRedirectUri,
            String responseType,
            String codeChallenge,
            String codeChallengeMethod
    ) {
        OAuthClientDetails client = oauthClientRegistryService.requireEnabledClient(requestedClientId);
        if (!"code".equals(responseType)
                || !client.redirectUri().equals(requestedRedirectUri)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid authorization request");
        }
        if (!"S256".equals(codeChallengeMethod)
                || codeChallenge == null
                || !codeChallenge.matches("[A-Za-z0-9_-]{43}")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "PKCE S256 is required");
        }
    }

    public boolean authenticateClient(String suppliedClientId, String suppliedSecret) {
        return oauthClientRegistryService.authenticateClient(suppliedClientId, suppliedSecret);
    }

    public String issueCode(String clientId, UserPrincipalDto principal, String codeChallenge) {
        Objects.requireNonNull(principal, "principal must not be null");
        OAuthClientDetails client = oauthClientRegistryService.requireEnabledClient(clientId);
        if (!principal.canAuthenticate()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Account is not active");
        }
        if (!client.tenantId().equals(principal.tenantId())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "User does not belong to this OAuth client");
        }
        Instant now = Instant.now(clock);
        grants.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().expiresAt()));
        Set<String> roles = principal.roles().isEmpty() ? Set.of("USER") : principal.roles();

        byte[] randomCode = new byte[32];
        secureRandom.nextBytes(randomCode);
        String code = Base64.getUrlEncoder().withoutPadding().encodeToString(randomCode);
        grants.put(code, new AuthorizationCodeGrant(
                principal.userId(),
                principal.tenantId(),
                client.appId(),
                roles,
                client.clientId(),
                client.redirectUri(),
                codeChallenge,
                now.plus(CODE_TTL)
        ));
        return code;
    }

    public TokenPairResponse redeemCode(
            String clientId,
            String code,
            String requestedRedirectUri,
            String codeVerifier
    ) {
        OAuthClientDetails client = oauthClientRegistryService.requireEnabledClient(clientId);
        if (code == null || code.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid authorization code");
        }
        AuthorizationCodeGrant grant = grants.remove(code);
        if (grant == null || !Instant.now(clock).isBefore(grant.expiresAt())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired authorization code");
        }
        if (!client.redirectUri().equals(requestedRedirectUri)
                || !grant.redirectUri().equals(requestedRedirectUri)
                || !constantTimeEquals(client.clientId(), grant.clientId())
                || !validCodeVerifier(codeVerifier)
                || !constantTimeEquals(grant.codeChallenge(), codeChallenge(codeVerifier))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired authorization code");
        }
        return tokenFacade.issueTokens(new IssueTokenCommand(
                grant.userId(),
                grant.tenantId(),
                grant.appId(),
                grant.roles()
        ));
    }

    private static String codeChallenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }

    private static boolean validCodeVerifier(String verifier) {
        return verifier != null && verifier.matches("[A-Za-z0-9._~-]{43,128}");
    }

    private static boolean constantTimeEquals(String expected, String supplied) {
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                supplied.getBytes(StandardCharsets.UTF_8)
        );
    }

    private record AuthorizationCodeGrant(
            java.util.UUID userId,
            String tenantId,
            String appId,
            Set<String> roles,
            String clientId,
            String redirectUri,
            String codeChallenge,
            Instant expiresAt
    ) {
        private AuthorizationCodeGrant {
            roles = Set.copyOf(roles);
        }
    }
}
