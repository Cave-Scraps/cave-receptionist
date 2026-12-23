package com.cavescraps.bastion.web.controller;

import com.cavescraps.bastion.audit.api.AuditFacade;
import com.cavescraps.bastion.audit.api.dto.AuditEventDto;
import com.cavescraps.bastion.audit.domain.model.AuditActionType;
import com.cavescraps.bastion.audit.domain.model.AuditOutcome;
import com.cavescraps.bastion.auth.api.AuthFacade;
import com.cavescraps.bastion.auth.api.dto.LoginCommand;
import com.cavescraps.bastion.auth.domain.exception.AuthenticationFailedException;
import com.cavescraps.bastion.auth.oauth2.AuthorizationCodeService;
import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.token.api.dto.TokenPairResponse;
import com.cavescraps.bastion.web.filter.CorrelationIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.slf4j.MDC;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

@RestController
@RequestMapping("/oauth2")
public class OAuthAuthorizationController {

    private static final String AUTH_REQUEST_ATTRIBUTE = "bastion.oauth.authorization_request";
    private static final String LOGIN_CSRF_ATTRIBUTE = "bastion.oauth.login_csrf";

    private final AuthFacade authFacade;
    private final AuditFacade auditFacade;
    private final AuthorizationCodeService authorizationCodeService;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    public OAuthAuthorizationController(
            AuthFacade authFacade,
            AuditFacade auditFacade,
            AuthorizationCodeService authorizationCodeService,
            Clock clock
    ) {
        this.authFacade = Objects.requireNonNull(authFacade, "authFacade must not be null");
        this.auditFacade = Objects.requireNonNull(auditFacade, "auditFacade must not be null");
        this.authorizationCodeService = Objects.requireNonNull(
                authorizationCodeService, "authorizationCodeService must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @GetMapping("/authorize")
    public ResponseEntity<String> authorize(
            @RequestParam(required = false) String response_type,
            @RequestParam(required = false) String client_id,
            @RequestParam(required = false) String redirect_uri,
            @RequestParam(required = false) String state,
            @RequestParam(required = false) String code_challenge,
            @RequestParam(required = false) String code_challenge_method,
            HttpServletRequest request
    ) {
        if (state == null || state.isBlank() || state.length() > 512) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid authorization request");
        }
        authorizationCodeService.validateAuthorizationRequest(
                client_id,
                redirect_uri,
                response_type,
                code_challenge,
                code_challenge_method
        );

        HttpSession session = request.getSession(true);
        session.setAttribute(AUTH_REQUEST_ATTRIBUTE, new PendingAuthorization(
                client_id,
                state,
                code_challenge,
                redirect_uri
        ));
        String csrfToken = newCsrfToken();
        session.setAttribute(LOGIN_CSRF_ATTRIBUTE, csrfToken);
        return loginPage(csrfToken, null, HttpStatus.OK);
    }

    @PostMapping("/login")
    public ResponseEntity<String> login(
            @RequestParam String csrf,
            @RequestParam String username,
            @RequestParam String password,
            HttpServletRequest request
    ) {
        HttpSession session = request.getSession(false);
        if (session == null
                || !(session.getAttribute(AUTH_REQUEST_ATTRIBUTE) instanceof PendingAuthorization pending)
                || !constantTimeEquals(
                        (String) session.getAttribute(LOGIN_CSRF_ATTRIBUTE),
                        csrf)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid sign-in request");
        }

        String normalizedUsername = username.trim();
        Instant now = Instant.now(clock);
        String tenantId = authorizationCodeService.getTenantId(pending.clientId());
        String appId = authorizationCodeService.getAppId(pending.clientId());
        UserPrincipalDto principal;
        try {
            principal = authFacade.authenticate(new LoginCommand(
                    tenantId,
                    appId,
                    normalizedUsername,
                    password,
                    null,
                    extractClientIp(request)
            ));
        } catch (AuthenticationFailedException ex) {
            recordLoginAudit(tenantId, appId, normalizedUsername, request, AuditOutcome.FAILURE, now);
            String nextCsrf = newCsrfToken();
            session.setAttribute(LOGIN_CSRF_ATTRIBUTE, nextCsrf);
            return loginPage(nextCsrf, "Sign-in failed. Check your credentials and try again.", HttpStatus.UNAUTHORIZED);
        }

        request.changeSessionId();
        String code = authorizationCodeService.issueCode(
                pending.clientId(), principal, pending.codeChallenge());
        session.removeAttribute(AUTH_REQUEST_ATTRIBUTE);
        session.removeAttribute(LOGIN_CSRF_ATTRIBUTE);
        recordLoginAudit(tenantId, appId, principal.userId().toString(), request, AuditOutcome.SUCCESS, now);

        String redirect = UriComponentsBuilder.fromUriString(pending.redirectUri())
                .queryParam("code", code)
                .queryParam("state", pending.state())
                .build()
                .encode()
                .toUriString();
        return ResponseEntity.status(HttpStatus.FOUND)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.LOCATION, redirect)
                .header("Referrer-Policy", "no-referrer")
                .build();
    }

    @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<Map<String, Object>> token(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestParam MultiValueMap<String, String> form
    ) {
        ClientCredentials credentials = parseBasicCredentials(authorization);
        if (credentials == null
                || !authorizationCodeService.authenticateClient(credentials.clientId(), credentials.secret())) {
            return oauthError(HttpStatus.UNAUTHORIZED, "invalid_client");
        }
        if (!"authorization_code".equals(form.getFirst("grant_type"))) {
            return oauthError(HttpStatus.BAD_REQUEST, "unsupported_grant_type");
        }

        try {
            TokenPairResponse pair = authorizationCodeService.redeemCode(
                    credentials.clientId(),
                    form.getFirst("code"),
                    form.getFirst("redirect_uri"),
                    form.getFirst("code_verifier")
            );
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("access_token", pair.accessToken());
            body.put("token_type", pair.tokenType());
            body.put("expires_in", pair.expiresInSeconds());
            body.put("refresh_token", pair.refreshToken());
            return ResponseEntity.ok()
                    .cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.PRAGMA, "no-cache")
                    .body(body);
        } catch (ResponseStatusException ex) {
            return oauthError(HttpStatus.BAD_REQUEST, "invalid_grant");
        }
    }

    private ResponseEntity<String> loginPage(String csrf, String error, HttpStatus status) {
        String errorHtml = (error == null) ? "" : "<p role=\"alert\">" + error + "</p>";
        String html = """
                <!doctype html>
                <html lang="en">
                <head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
                <title>Sign in</title></head>
                <body><main><h1>Sign in</h1>%s
                <form method="post" action="/oauth2/login">
                <input type="hidden" name="csrf" value="%s">
                <label>Email <input name="username" type="email" autocomplete="username" required></label>
                <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
                <button type="submit">Sign in</button>
                </form></main></body></html>
                """.formatted(errorHtml, csrf);
        return ResponseEntity.status(status)
                .contentType(MediaType.TEXT_HTML)
                .cacheControl(CacheControl.noStore())
                .header("Content-Security-Policy",
                        "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
                .header("X-Content-Type-Options", "nosniff")
                .header("Referrer-Policy", "no-referrer")
                .body(html);
    }

    private ResponseEntity<Map<String, Object>> oauthError(HttpStatus status, String error) {
        ResponseEntity.BodyBuilder response = ResponseEntity.status(status)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.PRAGMA, "no-cache");
        if ("invalid_client".equals(error)) {
            response.header(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"oauth2/token\"");
        }
        return response.body(Map.of("error", error));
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

    private String newCsrfToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private void recordLoginAudit(
            String tenantId,
            String appId,
            String principal,
            HttpServletRequest request,
            AuditOutcome outcome,
            Instant occurredAt
    ) {
        String correlationId = resolveCorrelationId(request);
        auditFacade.recordEvent(new AuditEventDto(
                null,
                tenantId,
                appId,
                principal,
                extractClientIp(request),
                request.getHeader(HttpHeaders.USER_AGENT),
                correlationId,
                AuditActionType.LOGIN,
                outcome,
                outcome == AuditOutcome.SUCCESS ? "OAuth authorization code issued" : "Login failed",
                occurredAt
        ));
    }

    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        return forwarded == null || forwarded.isBlank()
                ? request.getRemoteAddr()
                : forwarded.split(",")[0].trim();
    }

    private String resolveCorrelationId(HttpServletRequest request) {
        Object attr = request.getAttribute(CorrelationIdFilter.CORRELATION_ID_ATTRIBUTE);
        if (attr instanceof String value && !value.isBlank()) {
            return value.trim();
        }
        String mdc = MDC.get(CorrelationIdFilter.MDC_KEY);
        return mdc == null || mdc.isBlank() ? null : mdc.trim();
    }

    private static boolean constantTimeEquals(String expected, String supplied) {
        return expected != null && supplied != null && MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                supplied.getBytes(StandardCharsets.UTF_8)
        );
    }

    private record PendingAuthorization(
            String clientId,
            String state,
            String codeChallenge,
            String redirectUri
    ) {
    }

    private record ClientCredentials(String clientId, String secret) {
    }
}
