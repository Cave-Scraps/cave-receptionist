package com.cavescraps.bastion.routing.api;

import com.cavescraps.bastion.routing.api.dto.DownstreamHeadersDto;
import com.cavescraps.bastion.routing.api.dto.RateLimitDecisionDto;
import com.cavescraps.bastion.routing.api.dto.RouteDefinitionDto;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public interface RoutingFacade {

    /**
     * Resolves the matching route definition for the given HTTP method and request path.
     */
    RouteDefinitionDto resolveRoute(String method, String path);

    /**
     * Lists all currently registered route definitions.
     */
    List<RouteDefinitionDto> listRoutes();

    /**
     * Evaluates and records a rate-limit check for the given tenant, app, route, and caller identity.
     */
    RateLimitDecisionDto checkRateLimit(String tenantId, String appId, String routeId, String clientKey);

    /**
     * Builds validated downstream headers for forwarding a request to an upstream service.
     */
    DownstreamHeadersDto buildDownstreamHeaders(
            String tenantId,
            String appId,
            UUID userId,
            Set<String> roles,
            String correlationId
    );
}