package com.cavescraps.bastion.web.controller;

import com.cavescraps.bastion.auth.oauth2.OAuthClientAuthenticator;
import com.cavescraps.bastion.auth.oauth2.OAuthClientAuthenticator.AuthenticatedClient;
import com.cavescraps.bastion.identity.api.IdentityFacade;
import com.cavescraps.bastion.identity.api.dto.UserProfileDto;
import com.cavescraps.bastion.identity.domain.exception.UserAccountInactiveException;
import java.util.Objects;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth/service/users")
public class ServiceUserContactController {

    private static final String CORE_CLIENT_ID = "freestep-core";

    private final IdentityFacade identityFacade;
    private final OAuthClientAuthenticator clientAuthenticator;

    public ServiceUserContactController(
            IdentityFacade identityFacade,
            OAuthClientAuthenticator clientAuthenticator
    ) {
        this.identityFacade = Objects.requireNonNull(identityFacade, "identityFacade must not be null");
        this.clientAuthenticator = Objects.requireNonNull(
                clientAuthenticator, "clientAuthenticator must not be null");
    }

    @GetMapping("/{userId}/contact")
    public ResponseEntity<UserContactResponse> getContact(
            @PathVariable UUID userId,
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization
    ) {
        AuthenticatedClient client = clientAuthenticator.authenticateBasic(authorization);
        if (!CORE_CLIENT_ID.equals(client.clientId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "This OAuth client cannot access user contacts");
        }

        try {
            UserProfileDto profile = identityFacade.findProfileById(client.tenantId(), userId)
                    .orElseThrow(() -> new ResponseStatusException(
                            HttpStatus.NOT_FOUND, "User profile not found"));
            return ResponseEntity.ok()
                    .cacheControl(CacheControl.noStore())
                    .body(new UserContactResponse(profile.displayName(), profile.phoneNumber()));
        } catch (UserAccountInactiveException ex) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "User account is not active", ex);
        }
    }

    public record UserContactResponse(String displayName, String phoneNumber) {
    }
}
