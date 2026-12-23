package com.cavescraps.bastion.web.filter;

import com.cavescraps.bastion.token.api.TokenFacade;
import com.cavescraps.bastion.token.api.dto.TokenClaimsDto;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import org.slf4j.MDC;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

@Component
public class BearerTokenAuthenticationFilter extends OncePerRequestFilter {

    public static final String BEARER_PREFIX = "Bearer ";
    public static final String AUTHENTICATED_PRINCIPAL_ATTR = "bastion.authenticated.principal";

    private final TokenFacade tokenFacade;
    private final JsonMapper jsonMapper;
    private final Clock clock;

    public BearerTokenAuthenticationFilter(
            TokenFacade tokenFacade,
            JsonMapper jsonMapper,
            Clock clock
    ) {
        this.tokenFacade = Objects.requireNonNull(tokenFacade, "tokenFacade must not be null");
        this.jsonMapper = Objects.requireNonNull(jsonMapper, "jsonMapper must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    /**
     * Immutable principal extracted from a verified bearer token and placed on the request
     * and security context for downstream controllers, tenant/rate checks, and audit logging.
     */
    public record BearerPrincipal(
            String token,
            String tenantId,
            String appId,
            String subject,
            List<String> roles
    ) {
        public BearerPrincipal {
            roles = (roles == null) ? List.of() : List.copyOf(roles);
        }
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String headerValue = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (headerValue == null || !headerValue.startsWith(BEARER_PREFIX)) {
            filterChain.doFilter(request, response);
            return;
        }

        String rawToken = headerValue.substring(BEARER_PREFIX.length()).trim();
        if (rawToken.isEmpty()) {
            writeUnauthorized(response, request, "Bearer token must not be empty");
            return;
        }

        BearerPrincipal principal = authenticateToken(rawToken);
        if (principal == null) {
            writeUnauthorized(response, request, "Invalid or expired bearer token");
            return;
        }

        List<GrantedAuthority> authorities = principal.roles().stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(r -> !r.isEmpty())
                .map(r -> r.startsWith("ROLE_") ? r : "ROLE_" + r)
                .map(SimpleGrantedAuthority::new)
                .map(GrantedAuthority.class::cast)
                .toList();

        UsernamePasswordAuthenticationToken authentication =
                UsernamePasswordAuthenticationToken.authenticated(principal, null, authorities);

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
        request.setAttribute(AUTHENTICATED_PRINCIPAL_ATTR, principal);

        try {
            filterChain.doFilter(request, response);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    private BearerPrincipal authenticateToken(String rawToken) {
        try {
            TokenClaimsDto claims = tokenFacade.parseAndValidateAccessToken(rawToken);
            if (claims == null) {
                return null;
            }
            if (claims.expiresAt() != null && !claims.expiresAt().isAfter(Instant.now(clock))) {
                return null;
            }

            List<String> roles = claims.roles() == null
                    ? List.of()
                    : claims.roles().stream()
                            .filter(Objects::nonNull)
                            .map(String::trim)
                            .filter(r -> !r.isEmpty())
                            .toList();

            return new BearerPrincipal(
                    rawToken,
                    claims.tenantId(),
                    claims.appId(),
                    claims.userId().toString(),
                    roles
            );
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private void writeUnauthorized(
            HttpServletResponse response,
            HttpServletRequest request,
            String message
    ) throws IOException {
        SecurityContextHolder.clearContext();
        String correlationId = resolveCorrelationId(request);
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        if (correlationId != null) {
            response.setHeader(CorrelationIdFilter.CORRELATION_ID_HEADER, correlationId);
        }

        var errorPayload = new FilterErrorBody(
                Instant.now(clock),
                HttpStatus.UNAUTHORIZED.value(),
                HttpStatus.UNAUTHORIZED.getReasonPhrase(),
                "INVALID_BEARER_TOKEN",
                message,
                request.getRequestURI(),
                correlationId
        );

        try {
            response.getWriter().write(jsonMapper.writeValueAsString(errorPayload));
        } catch (JacksonException ignored) {
            response.getWriter().write("{\"code\":\"INVALID_BEARER_TOKEN\"}");
        }
    }

    private String resolveCorrelationId(HttpServletRequest request) {
        Object attr = request.getAttribute(CorrelationIdFilter.CORRELATION_ID_ATTRIBUTE);
        if (attr instanceof String s && !s.isBlank()) {
            return s.trim();
        }
        String header = request.getHeader(CorrelationIdFilter.CORRELATION_ID_HEADER);
        if (header != null && !header.isBlank()) {
            return header.trim();
        }
        String mdc = MDC.get(CorrelationIdFilter.MDC_KEY);
        return (mdc != null && !mdc.isBlank()) ? mdc.trim() : null;
    }

    private record FilterErrorBody(
            Instant timestamp,
            int status,
            String error,
            String code,
            String message,
            String path,
            String correlationId
    ) {
    }
}