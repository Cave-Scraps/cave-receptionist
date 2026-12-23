package com.cavescraps.bastion.routing.api.dto;

import java.time.Duration;
import java.util.Objects;
import java.util.Set;

public record RouteDefinitionDto(
        String routeId,
        String pathPrefix,
        String upstreamUri,
        Set<String> allowedMethods,
        boolean authenticationRequired,
        int maxRequestsPerWindow,
        Duration windowDuration,
        boolean stripPrefix
) {

    public RouteDefinitionDto {
        routeId = requireNonBlank(routeId, "routeId");
        pathPrefix = requireNonBlank(pathPrefix, "pathPrefix");
        upstreamUri = requireNonBlank(upstreamUri, "upstreamUri");
        allowedMethods = (allowedMethods == null) ? Set.of() : Set.copyOf(allowedMethods);
        if (maxRequestsPerWindow < 1) {
            throw new IllegalArgumentException("maxRequestsPerWindow must be at least 1");
        }
        windowDuration = (windowDuration == null || windowDuration.isZero() || windowDuration.isNegative())
                ? Duration.ofMinutes(1)
                : windowDuration;
    }

    private static String requireNonBlank(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }
}