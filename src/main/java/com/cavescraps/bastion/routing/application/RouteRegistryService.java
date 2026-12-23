package com.cavescraps.bastion.routing.application;

import com.cavescraps.bastion.routing.api.dto.RouteDefinitionDto;
import com.cavescraps.bastion.routing.domain.exception.RouteNotFoundException;
import com.cavescraps.bastion.routing.domain.model.RouteRule;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;

@Service
public class RouteRegistryService {

    private final Map<String, RouteRule> rulesById = new ConcurrentHashMap<>();

    public RouteRegistryService() {
        registerDefault(new RouteRule(
                "freestep-api",
                "/api/v1/freestep",
                "http://localhost:8081",
                Set.of("GET", "POST", "PUT", "PATCH", "DELETE"),
                true,
                120,
                Duration.ofMinutes(1),
                true
        ));
    }

    public RouteRegistryService(List<RouteRule> initialRules) {
        this();
        if (initialRules != null) {
            for (RouteRule rule : initialRules) {
                if (rule != null) {
                    register(rule);
                }
            }
        }
    }

    public final void register(RouteRule rule) {
        Objects.requireNonNull(rule, "rule must not be null");
        rulesById.put(rule.routeId(), rule);
    }

    private void registerDefault(RouteRule rule) {
        rulesById.putIfAbsent(rule.routeId(), rule);
    }

    public RouteRule findMatchingRule(String method, String path) {
        String normalizedMethod = normalizeRequired(method, "method").toUpperCase();
        String normalizedPath = normalizeRequired(path, "path");

        return rulesById.values().stream()
                .filter(rule -> rule.matches(normalizedMethod, normalizedPath))
                .max(Comparator.comparingInt(rule -> rule.pathPrefix().length()))
                .orElseThrow(() -> new RouteNotFoundException(normalizedMethod, normalizedPath));
    }

    public RouteRule findById(String routeId) {
        String normalizedId = normalizeRequired(routeId, "routeId");
        RouteRule rule = rulesById.get(normalizedId);
        if (rule == null) {
            throw new RouteNotFoundException("ANY", "/" + normalizedId, "Route not found for id: " + normalizedId);
        }
        return rule;
    }

    public List<RouteDefinitionDto> listDefinitions() {
        return rulesById.values().stream()
                .sorted(Comparator.comparing(RouteRule::pathPrefix))
                .map(RouteRegistryService::toDto)
                .toList();
    }

    public static RouteDefinitionDto toDto(RouteRule rule) {
        Objects.requireNonNull(rule, "rule must not be null");
        return new RouteDefinitionDto(
                rule.routeId(),
                rule.pathPrefix(),
                rule.upstreamUri(),
                rule.allowedMethods(),
                rule.authenticationRequired(),
                rule.maxRequestsPerWindow(),
                rule.windowDuration(),
                rule.stripPrefix()
        );
    }

    private static String normalizeRequired(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }
}