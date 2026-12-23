package com.cavescraps.bastion.web.controller;

import com.cavescraps.bastion.audit.api.AuditFacade;
import com.cavescraps.bastion.audit.api.dto.AuditEventDto;
import com.cavescraps.bastion.audit.domain.model.AuditActionType;
import com.cavescraps.bastion.audit.domain.model.AuditOutcome;
import com.cavescraps.bastion.auth.api.AuthFacade;
import com.cavescraps.bastion.auth.api.dto.AuthResponse;
import com.cavescraps.bastion.auth.api.dto.LoginCommand;
import com.cavescraps.bastion.auth.api.dto.LogoutCommand;
import com.cavescraps.bastion.auth.api.dto.OtpRequestCommand;
import com.cavescraps.bastion.auth.api.dto.OtpVerifyCommand;
import com.cavescraps.bastion.auth.domain.exception.AuthenticationFailedException;
import com.cavescraps.bastion.token.api.dto.RefreshTokenCommand;
import com.cavescraps.bastion.token.domain.exception.InvalidTokenException;
import com.cavescraps.bastion.token.domain.exception.TokenExpiredException;
import com.cavescraps.bastion.web.filter.BearerTokenAuthenticationFilter;
import com.cavescraps.bastion.web.filter.BearerTokenAuthenticationFilter.BearerPrincipal;
import com.cavescraps.bastion.web.filter.CorrelationIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import org.slf4j.MDC;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthFacade authFacade;
    private final AuditFacade auditFacade;
    private final Clock clock;

    public AuthController(
            AuthFacade authFacade,
            AuditFacade auditFacade,
            Clock clock
    ) {
        this.authFacade = Objects.requireNonNull(authFacade, "authFacade must not be null");
        this.auditFacade = Objects.requireNonNull(auditFacade, "auditFacade must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public record LoginRequest(
            @NotBlank String tenantId,
            @NotBlank String appId,
            @NotBlank String username,
            @NotBlank String secret
    ) {
    }

    public record RefreshRequest(
            @NotBlank String tenantId,
            @NotBlank String appId,
            @NotBlank String refreshToken
    ) {
    }

    public record OtpRequest(
            @NotBlank String tenantId,
            @NotBlank String appId,
            @NotBlank String destination
    ) {
    }

    public record OtpVerifyRequest(
            @NotBlank String tenantId,
            @NotBlank String appId,
            @NotBlank String destination,
            @NotBlank String code
    ) {
    }

    public record RevokeRequest(
            @NotBlank String tenantId,
            @NotBlank String appId,
            @NotBlank String token
    ) {
    }

    public record TokenPairResponse(
            String tokenType,
            String accessToken,
            String refreshToken,
            Instant issuedAt,
            long expiresInSeconds
    ) {
    }

    public record RevokeResponse(
            boolean revoked,
            Instant revokedAt
    ) {
    }

    public record PrincipalResponse(
            String subjectId,
            String tenantId,
            String appId,
            java.util.List<String> roles
    ) {
    }

    @GetMapping("/me")
    public PrincipalResponse me(HttpServletRequest request) {
        Object principal = request.getAttribute(BearerTokenAuthenticationFilter.AUTHENTICATED_PRINCIPAL_ATTR);
        if (!(principal instanceof BearerPrincipal bearerPrincipal)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "A valid access token is required");
        }
        return new PrincipalResponse(
                bearerPrincipal.subject(),
                bearerPrincipal.tenantId(),
                bearerPrincipal.appId(),
                bearerPrincipal.roles()
        );
    }

    @PostMapping("/login")
    public ResponseEntity<TokenPairResponse> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest
    ) {
        Instant now = Instant.now(clock);
        String correlationId = resolveCorrelationId(httpRequest);
        String tenantId = request.tenantId().trim();
        String appId = request.appId().trim();
        String username = request.username().trim();

        AuthResponse authResponse;
        try {
            authResponse = authFacade.login(new LoginCommand(
                    tenantId,
                    appId,
                    username,
                    request.secret(),
                    null,
                    extractClientIp(httpRequest)
            ));
        } catch (AuthenticationFailedException ex) {
            recordAudit(
                    tenantId,
                    appId,
                    username,
                    httpRequest,
                    correlationId,
                    AuditActionType.LOGIN,
                    AuditOutcome.FAILURE,
                    "Authentication failed for user " + username,
                    now
            );
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials", ex);
        }

        TokenPairResponse responseBody = new TokenPairResponse(
                authResponse.tokenType(),
                authResponse.accessToken(),
                authResponse.refreshToken(),
                now,
                authResponse.expiresInSeconds()
        );

        recordAudit(
                tenantId,
                appId,
                authResponse.userId().toString(),
                httpRequest,
                correlationId,
                AuditActionType.LOGIN,
                AuditOutcome.SUCCESS,
                "Issued token pair for user " + authResponse.userId(),
                now
        );

        return ResponseEntity.ok(responseBody);
    }

    @PostMapping("/otp/request")
    public ResponseEntity<Void> requestOtp(@Valid @RequestBody OtpRequest request) {
        authFacade.requestOtp(new OtpRequestCommand(
                request.tenantId(),
                request.appId(),
                request.destination(),
                "LOGIN"
        ));
        return ResponseEntity.accepted().build();
    }

    @PostMapping("/otp/verify")
    public ResponseEntity<AuthResponse> verifyOtp(
            @Valid @RequestBody OtpVerifyRequest request,
            HttpServletRequest httpRequest
    ) {
        Instant now = Instant.now(clock);
        String tenantId = request.tenantId().trim();
        String appId = request.appId().trim();
        String destination = request.destination().trim();
        try {
            AuthResponse response = authFacade.loginWithOtp(new OtpVerifyCommand(
                    tenantId,
                    appId,
                    destination,
                    request.code(),
                    "LOGIN"
            ));
            recordAudit(
                    tenantId,
                    appId,
                    response.userId().toString(),
                    httpRequest,
                    resolveCorrelationId(httpRequest),
                    AuditActionType.LOGIN,
                    AuditOutcome.SUCCESS,
                    "OTP login succeeded",
                    now
            );
            return ResponseEntity.ok().cacheControl(org.springframework.http.CacheControl.noStore())
                    .body(response);
        } catch (AuthenticationFailedException ex) {
            recordAudit(
                    tenantId,
                    appId,
                    destination,
                    httpRequest,
                    resolveCorrelationId(httpRequest),
                    AuditActionType.LOGIN,
                    AuditOutcome.FAILURE,
                    "OTP login failed",
                    now
            );
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid or expired OTP", ex);
        }
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenPairResponse> refresh(
            @Valid @RequestBody RefreshRequest request,
            HttpServletRequest httpRequest
    ) {
        Instant now = Instant.now(clock);
        String correlationId = resolveCorrelationId(httpRequest);
        String tenantId = request.tenantId().trim();
        String appId = request.appId().trim();

        AuthResponse refreshed;
        try {
            refreshed = authFacade.refresh(new RefreshTokenCommand(
                    request.refreshToken(),
                    tenantId,
                    appId,
                    null,
                    extractClientIp(httpRequest)
            ));
        } catch (InvalidTokenException | TokenExpiredException ex) {
            recordAudit(
                    tenantId,
                    appId,
                    null,
                    httpRequest,
                    correlationId,
                    AuditActionType.TOKEN_REFRESH,
                    AuditOutcome.FAILURE,
                    "Failed to refresh token pair",
                    now
            );
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid or expired refresh token");
        }

        TokenPairResponse responseBody = new TokenPairResponse(
                refreshed.tokenType(),
                refreshed.accessToken(),
                refreshed.refreshToken(),
                now,
                refreshed.expiresInSeconds()
        );

        recordAudit(
                tenantId,
                appId,
                null,
                httpRequest,
                correlationId,
                AuditActionType.TOKEN_REFRESH,
                AuditOutcome.SUCCESS,
                "Refreshed token pair",
                now
        );

        return ResponseEntity.ok(responseBody);
    }

    @PostMapping("/revoke")
    public ResponseEntity<RevokeResponse> revoke(
            @Valid @RequestBody RevokeRequest request,
            HttpServletRequest httpRequest
    ) {
        Instant now = Instant.now(clock);
        String correlationId = resolveCorrelationId(httpRequest);
        String tenantId = request.tenantId().trim();
        String appId = request.appId().trim();

        boolean revoked;
        try {
            revoked = authFacade.logout(new LogoutCommand(tenantId, appId, request.token()));
        } catch (InvalidTokenException ex) {
            recordAudit(
                    tenantId,
                    appId,
                    null,
                    httpRequest,
                    correlationId,
                    AuditActionType.TOKEN_REVOKED,
                    AuditOutcome.FAILURE,
                    "Failed to revoke supplied token",
                    now
            );
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid refresh token", ex);
        }

        recordAudit(
                tenantId,
                appId,
                null,
                httpRequest,
                correlationId,
                AuditActionType.TOKEN_REVOKED,
                revoked ? AuditOutcome.SUCCESS : AuditOutcome.FAILURE,
                revoked ? "Revoked supplied token" : "Token not found or already revoked",
                now
        );

        return ResponseEntity.status(HttpStatus.OK).body(new RevokeResponse(revoked, now));
    }

    private void recordAudit(
            String tenantId,
            String appId,
            String userId,
            HttpServletRequest request,
            String correlationId,
            AuditActionType actionType,
            AuditOutcome outcome,
            String detail,
            Instant occurredAt
    ) {
        String clientIp = extractClientIp(request);
        String userAgent = request.getHeader(HttpHeaders.USER_AGENT);
        auditFacade.recordEvent(new AuditEventDto(
                null,
                tenantId,
                appId,
                userId,
                clientIp,
                userAgent,
                correlationId,
                actionType,
                outcome,
                detail,
                occurredAt
        ));
    }

    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private String resolveCorrelationId(HttpServletRequest request) {
        Object attr = request.getAttribute(CorrelationIdFilter.CORRELATION_ID_ATTRIBUTE);
        if (attr instanceof String s && !s.isBlank()) {
            return s.trim();
        }
        String mdc = MDC.get(CorrelationIdFilter.MDC_KEY);
        return (mdc != null && !mdc.isBlank()) ? mdc.trim() : null;
    }
}