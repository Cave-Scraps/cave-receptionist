package com.cavescraps.bastion.auth.application;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.cavescraps.bastion.auth.api.AuthFacade;
import com.cavescraps.bastion.auth.api.dto.AuthResponse;
import com.cavescraps.bastion.auth.api.dto.LoginCommand;
import com.cavescraps.bastion.auth.api.dto.LogoutCommand;
import com.cavescraps.bastion.auth.api.dto.OAuth2LoginCommand;
import com.cavescraps.bastion.auth.api.dto.OtpRequestCommand;
import com.cavescraps.bastion.auth.api.dto.OtpVerifyCommand;
import com.cavescraps.bastion.auth.api.dto.RegisterCommand;
import com.cavescraps.bastion.auth.domain.exception.AuthenticationFailedException;
import com.cavescraps.bastion.auth.domain.exception.DuplicateAccountException;
import com.cavescraps.bastion.auth.oauth2.GoogleOAuth2Authenticator;
import com.cavescraps.bastion.auth.oauth2.GoogleOAuth2Authenticator.VerifiedGoogleIdentity;
import com.cavescraps.bastion.auth.password.PasswordAuthenticator;
import com.cavescraps.bastion.identity.api.IdentityFacade;
import com.cavescraps.bastion.identity.api.IdentityFacade.CredentialRecord;
import com.cavescraps.bastion.identity.api.dto.LinkIdentityCommand;
import com.cavescraps.bastion.identity.api.dto.ProvisionUserCommand;
import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.identity.api.enums.IdentityProvider;
import com.cavescraps.bastion.notification.client.NotificationServiceClient;
import com.cavescraps.bastion.notification.client.NotificationServiceException;
import com.cavescraps.bastion.tenant.api.TenantFacade;
import com.cavescraps.bastion.token.api.TokenFacade;
import com.cavescraps.bastion.token.api.dto.IssueTokenCommand;
import com.cavescraps.bastion.token.api.dto.RefreshTokenCommand;
import com.cavescraps.bastion.token.api.dto.TokenClaimsDto;
import com.cavescraps.bastion.token.api.dto.TokenPairResponse;

@Service
public class AuthServiceImpl implements AuthFacade {

    private static final String DEFAULT_ROLE = "USER";

    private final IdentityFacade identityFacade;
    private final TokenFacade tokenFacade;
    private final PasswordAuthenticator passwordAuthenticator;
    private final NotificationServiceClient notificationServiceClient;
    private final GoogleOAuth2Authenticator googleOAuth2Authenticator;
    private final TenantFacade tenantFacade;

    public AuthServiceImpl(
            IdentityFacade identityFacade,
            TokenFacade tokenFacade,
            PasswordAuthenticator passwordAuthenticator,
            NotificationServiceClient notificationServiceClient,
            GoogleOAuth2Authenticator googleOAuth2Authenticator,
            TenantFacade tenantFacade
    ) {
        this.identityFacade = Objects.requireNonNull(identityFacade, "identityFacade must not be null");
        this.tokenFacade = Objects.requireNonNull(tokenFacade, "tokenFacade must not be null");
        this.passwordAuthenticator = Objects.requireNonNull(
                passwordAuthenticator, "passwordAuthenticator must not be null");
        this.notificationServiceClient = Objects.requireNonNull(
                notificationServiceClient, "notificationServiceClient must not be null");
        this.googleOAuth2Authenticator = Objects.requireNonNull(
                googleOAuth2Authenticator, "googleOAuth2Authenticator must not be null");
        this.tenantFacade = Objects.requireNonNull(tenantFacade, "tenantFacade must not be null");
    }

    @Override
    public AuthResponse login(LoginCommand command) {
        UserPrincipalDto principal = authenticate(command);
        return issueAuthResponse(
                principal.tenantId(),
                normalizeRequired(command.appId(), "appId"),
                principal.userId(),
                principal.roles()
        );
    }

    @Override
    public UserPrincipalDto authenticate(LoginCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String tenantId = normalizeRequired(command.tenantId(), "tenantId");
        String appId = normalizeRequired(command.appId(), "appId");
        validateAppContext(tenantId, appId);
        String identifier = normalizeRequired(command.identifier(), "identifier");
        String password = requireNonBlank(command.password(), "password");

        try {
            CredentialRecord credential = identityFacade
                    .findCredential(tenantId, IdentityProvider.EMAIL_PASSWORD, identifier)
                    .orElseThrow(() -> new AuthenticationFailedException(
                            "Invalid credentials for identifier " + identifier + " in tenant " + tenantId));

            passwordAuthenticator.verify(password, credential.secretHash());

            UserPrincipalDto principal = credential.principal();
            if (!principal.canAuthenticate()) {
                throw new AuthenticationFailedException("Account is not active");
            }
            identityFacade.recordLoginSuccess(tenantId, IdentityProvider.EMAIL_PASSWORD, identifier);
            return principal;
        } catch (AuthenticationFailedException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new AuthenticationFailedException(
                    "Authentication failed for tenant " + tenantId, ex);
        }
    }

    @Override
    public AuthResponse register(RegisterCommand command) {
        return registerWithRole(command, DEFAULT_ROLE);
    }

    private AuthResponse registerWithRole(RegisterCommand command, String assignedRole) {
        Objects.requireNonNull(command, "command must not be null");
        String tenantId = normalizeRequired(command.tenantId(), "tenantId");
        String appId = normalizeRequired(command.appId(), "appId");
        validateAppContext(tenantId, appId);
        String email = normalizeEmail(command.email());
        String password = requireNonBlank(command.password(), "password");

        if (identityFacade.findCredential(tenantId, IdentityProvider.EMAIL_PASSWORD, email).isPresent()) {
            throw new DuplicateAccountException(
                    tenantId,
                    "Account already exists for " + email + " in tenant " + tenantId);
        }

        try {
            String hashedPassword = passwordAuthenticator.hash(password);
            UserPrincipalDto principal = identityFacade.resolveOrProvision(
                    new ProvisionUserCommand(
                            tenantId,
                            IdentityProvider.EMAIL_PASSWORD,
                            email,
                            hashedPassword,
                            false,
                            command.displayName(),
                            Set.of(assignedRole)
                    )
            );
            identityFacade.recordLoginSuccess(tenantId, IdentityProvider.EMAIL_PASSWORD, email);
            return issueAuthResponse(tenantId, appId, principal.userId(), principal.roles());
        } catch (DuplicateAccountException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            if (isDuplicateAccountCause(ex)) {
                throw new DuplicateAccountException(
                        tenantId,
                        "Account already exists for " + email + " in tenant " + tenantId,
                        ex);
            }
            throw ex;
        }
    }

    @Override
    public void requestOtp(OtpRequestCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String tenantId = normalizeRequired(command.tenantId(), "tenantId");
        String appId = normalizeRequired(command.appId(), "appId");
        validateAppContext(tenantId, appId);
        requireLoginOtpPurpose(command.purpose());
        requireAuthMethodAllowed(tenantId, appId, "OTP");
        String destination = normalizeRequired(command.destination(), "destination");
        notificationServiceClient.sendOtp(tenantId, appId, destination, command.purpose());
    }

    @Override
    public AuthResponse loginWithOtp(OtpVerifyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String tenantId = normalizeRequired(command.tenantId(), "tenantId");
        String appId = normalizeRequired(command.appId(), "appId");
        validateAppContext(tenantId, appId);
        requireLoginOtpPurpose(command.purpose());
        requireAuthMethodAllowed(tenantId, appId, "OTP");
        String destination = normalizeRequired(command.destination(), "destination");
        IdentityProvider otpProvider = destination.contains("@")
                ? IdentityProvider.EMAIL_OTP
                : IdentityProvider.PHONE_OTP;
        String purpose = normalizeRequired(command.purpose(), "purpose");
        String code = requireNonBlank(command.code(), "code");

        try {
            if (!notificationServiceClient.verifyOtp(tenantId, appId, destination, purpose, code)) {
                throw new AuthenticationFailedException("Invalid or expired OTP");
            }

            UserPrincipalDto principal = identityFacade.resolveOrProvision(
                    new ProvisionUserCommand(
                            tenantId,
                            otpProvider,
                            destination,
                            null,
                            true,
                            null,
                            Set.of(DEFAULT_ROLE)
                    )
            );
            identityFacade.recordLoginSuccess(tenantId, otpProvider, destination);
            return issueAuthResponse(tenantId, appId, principal.userId(), principal.roles());
        } catch (AuthenticationFailedException ex) {
            throw ex;
        } catch (NotificationServiceException ex) {
            if (ex.upstreamStatus() == 400 || ex.upstreamStatus() == 410) {
                throw new AuthenticationFailedException("Invalid or expired OTP", ex);
            }
            throw ex;
        } catch (RuntimeException ex) {
            throw new AuthenticationFailedException(
                    "OTP authentication failed for tenant " + tenantId, ex);
        }
    }

    public AuthResponse loginWithGoogle(OAuth2LoginCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String tenantId = normalizeRequired(command.tenantId(), "tenantId");
        String appId = normalizeRequired(command.appId(), "appId");
        validateAppContext(tenantId, appId);

        try {
            VerifiedGoogleIdentity identity = resolveVerifiedGoogleIdentity(command);
            String googleSubject = normalizeRequired(identity.subject(), "google.subject");
            String email = identity.email() != null && !identity.email().isBlank()
                    ? normalizeEmail(identity.email())
                    : null;

            UserPrincipalDto principal = identityFacade
                    .findCredential(tenantId, IdentityProvider.GOOGLE, googleSubject)
                    .map(CredentialRecord::principal)
                    .or(() -> email != null
                            ? identityFacade.findCredential(tenantId, IdentityProvider.EMAIL_PASSWORD, email)
                                    .map(existing -> identityFacade.linkIdentity(
                                            new LinkIdentityCommand(
                                                    existing.principal().userId(),
                                                    tenantId,
                                                    IdentityProvider.GOOGLE,
                                                    googleSubject,
                                                    null,
                                                    true
                                            )))
                            : java.util.Optional.empty())
                    .orElseGet(() -> identityFacade.resolveOrProvision(
                            new ProvisionUserCommand(
                                    tenantId,
                                    IdentityProvider.GOOGLE,
                                    googleSubject,
                                    null,
                                    true,
                                    email,
                                    email,
                                    null,
                                    Set.of(DEFAULT_ROLE)
                            )
                    ));

            identityFacade.recordLoginSuccess(tenantId, IdentityProvider.GOOGLE, googleSubject);
            return issueAuthResponse(tenantId, appId, principal.userId(), principal.roles());
        } catch (AuthenticationFailedException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new AuthenticationFailedException(
                    "Google OAuth2 authentication failed for tenant " + tenantId, ex);
        }
    }

    @Override
    public AuthResponse refresh(RefreshTokenCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        validateAppContext(command.tenantId(), command.appId());
        TokenPairResponse rotatedPair = tokenFacade.refreshTokens(command);
        TokenClaimsDto claims = tokenFacade.parseAndValidateAccessToken(rotatedPair.accessToken());
        return AuthResponse.fromTokenPair(rotatedPair, claims.userId(), claims.tenantId());
    }

    @Override
    public boolean logout(LogoutCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String tenantId = normalizeRequired(command.tenantId(), "tenantId");
        String appId = normalizeRequired(command.appId(), "appId");
        validateAppContext(tenantId, appId);
        String refreshToken = requireNonBlank(command.refreshToken(), "refreshToken");
        return tokenFacade.revokeRefreshToken(tenantId, appId, refreshToken);
    }

    private VerifiedGoogleIdentity resolveVerifiedGoogleIdentity(OAuth2LoginCommand command) {
        if (command.idToken() != null && !command.idToken().isBlank()) {
            return googleOAuth2Authenticator.verifyIdToken(command.idToken().trim());
        }
        if (command.authorizationCode() != null && !command.authorizationCode().isBlank()) {
            return googleOAuth2Authenticator.exchangeAuthorizationCode(command.authorizationCode().trim());
        }
        throw new AuthenticationFailedException(
                "Either idToken or authorizationCode must be provided for Google login");
    }

    private AuthResponse issueAuthResponse(String tenantId, String appId, UUID userId, Set<String> roles) {
        Set<String> normalizedRoles = normalizeRoles(roles);
        TokenPairResponse tokenPair = tokenFacade.issueTokens(
                new IssueTokenCommand(userId, tenantId, appId, normalizedRoles)
        );
        return AuthResponse.fromTokenPair(tokenPair, userId, tenantId);
    }

    private void validateAppContext(String tenantId, String appId) {
        tenantFacade.resolveContext(tenantId, appId);
    }

    private void requireAuthMethodAllowed(String tenantId, String appId, String authMethod) {
        if (!tenantFacade.isAuthMethodAllowed(tenantId, appId, authMethod)) {
            throw new AuthenticationFailedException(authMethod + " authentication is not enabled for this app");
        }
    }

    private void requireLoginOtpPurpose(String purpose) {
        if (!"LOGIN".equalsIgnoreCase(normalizeRequired(purpose, "purpose"))) {
            throw new IllegalArgumentException("Only LOGIN OTPs can be used for authentication");
        }
    }

    private Set<String> normalizeRoles(Set<String> roles) {
        LinkedHashSet<String> normalized = new LinkedHashSet<>();
        if (roles != null) {
            for (String role : roles) {
                if (role != null && !role.isBlank()) {
                    normalized.add(role.trim().toUpperCase(Locale.ROOT));
                }
            }
        }
        if (normalized.isEmpty()) {
            normalized.add(DEFAULT_ROLE);
        }
        return Set.copyOf(normalized);
    }

    private String normalizeRequired(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return value.trim();
    }

    private String normalizeEmail(String email) {
        return normalizeRequired(email, "email").toLowerCase(Locale.ROOT);
    }

    private String requireNonBlank(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return value;
    }

    private boolean isDuplicateAccountCause(Throwable throwable) {
        Throwable current = throwable;
        while (current != null) {
            String message = current.getMessage();
            if (message != null) {
                String lower = message.toLowerCase(Locale.ROOT);
                if (lower.contains("duplicate")
                        || lower.contains("already exists")
                        || lower.contains("unique constraint")) {
                    return true;
                }
            }
            current = current.getCause();
        }
        return false;
    }
}