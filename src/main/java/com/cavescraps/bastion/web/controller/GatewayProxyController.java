package com.cavescraps.bastion.web.controller;

import com.cavescraps.bastion.audit.api.AuditFacade;
import com.cavescraps.bastion.audit.api.dto.AuditEventDto;
import com.cavescraps.bastion.audit.domain.model.AuditActionType;
import com.cavescraps.bastion.audit.domain.model.AuditOutcome;
import com.cavescraps.bastion.web.filter.BearerTokenAuthenticationFilter;
import com.cavescraps.bastion.web.filter.CorrelationIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

@RestController
public class GatewayProxyController {

    private final AuditFacade auditFacade;
    private final Clock clock;
    private final RestClient restClient;
    private final String defaultUpstreamBaseUrl;

    public GatewayProxyController(
            AuditFacade auditFacade,
            Clock clock,
            @Value("${bastion.gateway.default-upstream:http://localhost:8081}") String defaultUpstreamBaseUrl
    ) {
        this.auditFacade = Objects.requireNonNull(auditFacade, "auditFacade must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.defaultUpstreamBaseUrl = Objects.requireNonNull(
                defaultUpstreamBaseUrl,
                "defaultUpstreamBaseUrl must not be null"
        );
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(3000);
        requestFactory.setReadTimeout(10000);
        this.restClient = RestClient.builder()
                .requestFactory(requestFactory)
                .build();
    }

    @RequestMapping("/gateway/**")
    public ResponseEntity<byte[]> proxy(
            HttpMethod method,
            HttpServletRequest request,
            @RequestBody(required = false) byte[] body
    ) throws IOException {
        Instant now = Instant.now(clock);
        String correlationId = resolveCorrelationId(request);
        BearerTokenAuthenticationFilter.BearerPrincipal principal = resolvePrincipal(request);

        String fullPath = request.getRequestURI();
        String downstreamSubPath = fullPath.startsWith("/gateway")
                ? fullPath.substring("/gateway".length())
                : fullPath;
        if (downstreamSubPath.isEmpty()) {
            downstreamSubPath = "/";
        }

        String query = request.getQueryString();
        String targetUrl = defaultUpstreamBaseUrl.replaceAll("/+$", "")
                + downstreamSubPath
                + (query != null && !query.isBlank() ? "?" + query : "");

        String tenantId = (principal != null) ? principal.tenantId() : "unknown";
        String appId = (principal != null) ? principal.appId() : "unknown";
        String userId = (principal != null) ? principal.subject() : "anonymous";
        String rolesHeader = (principal != null) ? String.join(",", principal.roles()) : "";

        try {
            ResponseEntity<byte[]> upstreamResponse = restClient.method(method != null ? method : HttpMethod.GET)
                    .uri(URI.create(targetUrl))
                    .headers(headers -> {
                        if (request.getContentType() != null) {
                            headers.set(HttpHeaders.CONTENT_TYPE, request.getContentType());
                        }
                        if (correlationId != null) {
                            headers.set(CorrelationIdFilter.CORRELATION_ID_HEADER, correlationId);
                        }
                        headers.set("X-Tenant-Id", tenantId);
                        headers.set("X-App-Id", appId);
                        headers.set("X-User-Id", userId);
                        headers.set("X-User-Roles", rolesHeader);
                    })
                    .body(body != null ? body : new byte[0])
                    .retrieve()
                    .toEntity(byte[].class);

            recordAudit(
                    tenantId,
                    appId,
                    userId,
                    request,
                    correlationId,
                    AuditOutcome.SUCCESS,
                    "Proxied " + method + " " + downstreamSubPath + " -> " + upstreamResponse.getStatusCode().value(),
                    now
            );

            return ResponseEntity
                    .status(upstreamResponse.getStatusCode())
                    .headers(copySafeResponseHeaders(upstreamResponse.getHeaders(), correlationId))
                    .body(upstreamResponse.getBody());
        } catch (RestClientResponseException ex) {
            recordAudit(
                    tenantId,
                    appId,
                    userId,
                    request,
                    correlationId,
                    AuditOutcome.FAILURE,
                    "Upstream returned " + ex.getStatusCode().value() + " for " + downstreamSubPath,
                    now
            );
            return ResponseEntity
                    .status(ex.getStatusCode())
                    .headers(copySafeResponseHeaders(ex.getResponseHeaders(), correlationId))
                    .body(ex.getResponseBodyAsByteArray());
        }
    }

    private HttpHeaders copySafeResponseHeaders(HttpHeaders source, String correlationId) {
        HttpHeaders target = new HttpHeaders();
        if (source != null) {
            for (String name : source.headerNames()) {
                if (name == null) {
                    continue;
                }
                String lower = name.toLowerCase();
                if (lower.equals("transfer-encoding")
                        || lower.equals("connection")
                        || lower.equals("content-length")) {
                    continue;
                }
                List<String> values = source.get(name);
                if (values != null && !values.isEmpty()) {
                    target.put(name, values);
                }
            }
        }
        if (correlationId != null && !correlationId.isBlank()) {
            target.set(CorrelationIdFilter.CORRELATION_ID_HEADER, correlationId);
        }
        return target;
    }

    private BearerTokenAuthenticationFilter.BearerPrincipal resolvePrincipal(HttpServletRequest request) {
        Object attr = request.getAttribute(BearerTokenAuthenticationFilter.AUTHENTICATED_PRINCIPAL_ATTR);
        if (attr instanceof BearerTokenAuthenticationFilter.BearerPrincipal principal) {
            return principal;
        }
        return null;
    }

    private void recordAudit(
            String tenantId,
            String appId,
            String userId,
            HttpServletRequest request,
            String correlationId,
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
                AuditActionType.GATEWAY_REQUEST,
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