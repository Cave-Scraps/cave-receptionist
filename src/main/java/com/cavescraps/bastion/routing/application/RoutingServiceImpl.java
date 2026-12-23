package com.cavescraps.bastion.routing.application;

import com.cavescraps.bastion.routing.api.RoutingFacade;
import com.cavescraps.bastion.routing.api.dto.DownstreamHeadersDto;
import com.cavescraps.bastion.routing.api.dto.RateLimitDecisionDto;
import com.cavescraps.bastion.routing.api.dto.RouteDefinitionDto;
import com.cavescraps.bastion.routing.domain.model.RouteRule;
import com.cavescraps.bastion.tenant.api.TenantFacade;
import com.cavescraps.bastion.tenant.api.dto.TenantContextDto;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class RoutingServiceImpl implements RoutingFacade {

    private final RouteRegistryService routeRegistryService;
    private final RedisRateLimiterService rateLimiterService;
    private final TenantFacade tenantFacade;

    public RoutingServiceImpl(
            RouteRegistryService routeRegistryService,
            RedisRateLimiterService rateLimiterService,
            TenantFacade tenantFacade
    ) {
        this.routeRegistryService = Objects.requireNonNull(routeRegistryService, "routeRegistryService must not be null");
        this.rateLimiterService = Objects.requireNonNull(rateLimiterService, "rateLimiterService must not be null");
        this.tenantFacade = Objects.requireNonNull(tenantFacade, "tenantFacade must not be null");
    }

    @Override
    public RouteDefinitionDto resolveRoute(String method, String path) {
        RouteRule rule = routeRegistryService.findMatchingRule(method, path);
        return RouteRegistryService.toDto(rule);
    }

    @Override
    public List<RouteDefinitionDto> listRoutes() {
        return routeRegistryService.listDefinitions();
    }

    @Override
    public RateLimitDecisionDto checkRateLimit(String tenantId, String appId, String routeId, String clientKey) {
        TenantContextDto tenantContext = tenantFacade.resolveContext(tenantId, appId);
        RouteRule rule = routeRegistryService.findById(routeId);

        int effectiveLimit = adjustLimitForTier(rule.maxRequestsPerWindow(), tenantContext.rateLimitTier());
        return rateLimiterService.checkQuota(
                tenantContext.tenantId(),
                tenantContext.appId(),
                rule.routeId(),
                clientKey,
                effectiveLimit,
                rule.windowDuration()
        );
    }

    @Override
    public DownstreamHeadersDto buildDownstreamHeaders(
            String tenantId,
            String appId,
            UUID userId,
            Set<String> roles,
            String correlationId
    ) {
        TenantContextDto tenantContext = tenantFacade.resolveContext(tenantId, appId);
        String resolvedUserId = (userId == null) ? null : userId.toString();
        return new DownstreamHeadersDto(
                resolvedUserId,
                tenantContext.tenantId(),
                tenantContext.appId(),
                roles,
                correlationId
        );
    }

    private int adjustLimitForTier(int baseLimit, String rateLimitTier) {
        if (rateLimitTier == null) {
            return baseLimit;
        }
        return switch (rateLimitTier.trim().toUpperCase()) {
            case "ENTERPRISE", "HIGH" -> baseLimit * 3;
            case "PRO", "ELEVATED" -> baseLimit * 2;
            case "RESTRICTED", "LOW" -> Math.max(1, baseLimit / 2);
            default -> baseLimit;
        };
    }
}