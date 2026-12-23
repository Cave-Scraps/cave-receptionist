package com.cavescraps.bastion.web.controller;

import com.cavescraps.bastion.auth.api.AuthFacade;
import com.cavescraps.bastion.auth.api.dto.AuthResponse;
import com.cavescraps.bastion.auth.api.dto.RegisterCommand;
import com.cavescraps.bastion.auth.domain.exception.DuplicateAccountException;
import com.cavescraps.bastion.auth.oauth2.OAuthClientAuthenticator;
import com.cavescraps.bastion.auth.oauth2.OAuthClientAuthenticator.AuthenticatedClient;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import java.util.Objects;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth/register")
public class UserRegistrationController {

    private final AuthFacade authFacade;
    private final OAuthClientAuthenticator clientAuthenticator;

    public UserRegistrationController(
            AuthFacade authFacade,
            OAuthClientAuthenticator clientAuthenticator
    ) {
        this.authFacade = Objects.requireNonNull(authFacade, "authFacade must not be null");
        this.clientAuthenticator = Objects.requireNonNull(
                clientAuthenticator, "clientAuthenticator must not be null");
    }

    public record UserRegistrationRequest(
            @NotBlank @Email String email,
            @NotBlank String password,
            String displayName
    ) {
    }

    @PostMapping
    public ResponseEntity<AuthResponse> registerUser(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @Valid @RequestBody UserRegistrationRequest request,
            HttpServletRequest httpRequest
    ) {
        AuthenticatedClient client = clientAuthenticator.authenticateBasic(authorization);

        try {
            AuthResponse response = authFacade.register(new RegisterCommand(
                    client.tenantId(),
                    client.appId(),
                    request.email(),
                    request.password(),
                    request.displayName(),
                    null,
                    extractClientIp(httpRequest)
            ));
            return ResponseEntity.status(HttpStatus.CREATED)
                    .cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.PRAGMA, "no-cache")
                    .body(response);
        } catch (DuplicateAccountException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An account already exists for this email", ex);
        }
    }

    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        return forwarded == null || forwarded.isBlank()
                ? request.getRemoteAddr()
                : forwarded.split(",")[0].trim();
    }

}
