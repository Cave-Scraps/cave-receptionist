package com.cavescraps.bastion.web.controller;

import com.cavescraps.bastion.identity.api.IdentityFacade;
import com.cavescraps.bastion.identity.api.dto.UpdateUserProfileCommand;
import com.cavescraps.bastion.identity.api.dto.UserProfileDto;
import com.cavescraps.bastion.identity.domain.exception.UserAccountInactiveException;
import com.cavescraps.bastion.identity.domain.exception.UserNotFoundException;
import com.cavescraps.bastion.web.filter.BearerTokenAuthenticationFilter;
import com.cavescraps.bastion.web.filter.BearerTokenAuthenticationFilter.BearerPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth/profile")
public class UserProfileController {

    private final IdentityFacade identityFacade;

    public UserProfileController(IdentityFacade identityFacade) {
        this.identityFacade = Objects.requireNonNull(identityFacade, "identityFacade must not be null");
    }

    public record ProfileUpdateRequest(
            @Size(max = 255) String displayName,
            @Size(max = 32) String phoneNumber,
            String email
    ) {
    }

    public record ProfileResponse(
            String subjectId,
            String tenantId,
            String appId,
            List<String> roles,
            String displayName,
            String email,
            String phoneNumber
    ) {
        public ProfileResponse {
            roles = roles == null ? List.of() : List.copyOf(roles);
        }
    }

    @GetMapping
    public ProfileResponse getProfile(HttpServletRequest request) {
        BearerPrincipal principal = requirePrincipal(request);
        try {
            UserProfileDto profile = identityFacade.findProfileById(principal.tenantId(), userId(principal))
                    .orElseThrow(() -> new ResponseStatusException(
                            HttpStatus.NOT_FOUND, "User profile not found"));
            return toResponse(principal, profile);
        } catch (UserAccountInactiveException ex) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Account is not active", ex);
        }
    }

    @PatchMapping
    public ProfileResponse updateProfile(
            @Valid @RequestBody ProfileUpdateRequest update,
            HttpServletRequest request
    ) {
        if (update.displayName() == null && update.phoneNumber() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "At least one profile field is required");
        }
        if (update.email() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Email is read-only");
        }
        BearerPrincipal principal = requirePrincipal(request);
        UserProfileDto profile;
        try {
            profile = identityFacade.updateProfile(new UpdateUserProfileCommand(
                    principal.tenantId(),
                    userId(principal),
                    update.displayName(),
                    update.phoneNumber()
            ));
        } catch (IllegalArgumentException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid profile update", ex);
        } catch (UserAccountInactiveException ex) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Account is not active", ex);
        } catch (UserNotFoundException ex) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "User profile not found", ex);
        }
        return toResponse(principal, profile);
    }

    private BearerPrincipal requirePrincipal(HttpServletRequest request) {
        Object principal = request.getAttribute(BearerTokenAuthenticationFilter.AUTHENTICATED_PRINCIPAL_ATTR);
        if (!(principal instanceof BearerPrincipal authenticatedPrincipal)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "A valid access token is required");
        }
        return authenticatedPrincipal;
    }

    private UUID userId(BearerPrincipal principal) {
        try {
            return UUID.fromString(principal.subject());
        } catch (IllegalArgumentException ex) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid access token subject", ex);
        }
    }

    private ProfileResponse toResponse(BearerPrincipal principal, UserProfileDto profile) {
        return new ProfileResponse(
                principal.subject(),
                principal.tenantId(),
                principal.appId(),
                principal.roles(),
                profile.displayName(),
                profile.email(),
                profile.phoneNumber()
        );
    }
}
