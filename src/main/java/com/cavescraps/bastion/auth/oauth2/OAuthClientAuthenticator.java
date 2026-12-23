package com.cavescraps.bastion.auth.oauth2;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
public class OAuthClientAuthenticator {

    private final AuthorizationCodeService authorizationCodeService;

    public OAuthClientAuthenticator(AuthorizationCodeService authorizationCodeService) {
        this.authorizationCodeService = Objects.requireNonNull(
                authorizationCodeService, "authorizationCodeService must not be null");
    }

    public AuthenticatedClient authenticateBasic(String authorization) {
        ClientCredentials credentials = parseBasicCredentials(authorization);
        if (credentials == null
                || !authorizationCodeService.authenticateClient(
                        credentials.clientId(), credentials.secret())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid OAuth client credentials");
        }
        return new AuthenticatedClient(
                credentials.clientId(),
                authorizationCodeService.getTenantId(credentials.clientId()),
                authorizationCodeService.getAppId(credentials.clientId())
        );
    }

    private ClientCredentials parseBasicCredentials(String authorization) {
        if (authorization == null || !authorization.startsWith("Basic ")) {
            return null;
        }
        try {
            String decoded = new String(
                    Base64.getDecoder().decode(authorization.substring("Basic ".length())),
                    StandardCharsets.UTF_8
            );
            int delimiter = decoded.indexOf(':');
            if (delimiter <= 0) {
                return null;
            }
            return new ClientCredentials(decoded.substring(0, delimiter), decoded.substring(delimiter + 1));
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    public record AuthenticatedClient(String clientId, String tenantId, String appId) {
    }

    private record ClientCredentials(String clientId, String secret) {
    }
}
