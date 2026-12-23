package com.cavescraps.bastion.routing.domain.model;

import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

public record RouteRule(
        String routeId,
        String pathPrefix,
        String upstreamUri,
        Set<String> allowedMethods,
        boolean authenticationRequired,
        int maxRequestsPerWindow,
        Duration windowDuration,
        boolean stripPrefix
) {

    public RouteRule {
        routeId = requireNonBlank(routeId, "routeId");
        pathPrefix = normalizePathPrefix(pathPrefix);
        upstreamUri = requireNonBlank(upstreamUri, "upstreamUri");

        allowedMethods = (allowedMethods == null || allowedMethods.isEmpty())
                ? Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
                : allowedMethods.stream()
                        .filter(Objects::nonNull)
                        .map(String::trim)
                        .filter(m -> !m.isEmpty())
                        .map(String::toUpperCase)
                        .collect(Collectors.collectingAndThen(
                                Collectors.toUnmodifiableSet(),
                                set -> set.isEmpty()
                                        ? Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
                                        : set
                        ));

        if (maxRequestsPerWindow < 1) {
            throw new IllegalArgumentException("maxRequestsPerWindow must be at least 1");
        }
        windowDuration = (windowDuration == null || windowDuration.isZero() || windowDuration.isNegative())
                ? Duration.ofMinutes(1)
                : windowDuration;
    }

    public boolean matches(String method, String requestPath) {
        if (requestPath == null || requestPath.isBlank()) {
            return false;
        }
        String normalizedPath = requestPath.trim();
        boolean prefixMatch = normalizedPath.equals(pathPrefix)
                || normalizedPath.startsWith(pathPrefix.endsWith("/") ? pathPrefix : pathPrefix + "/");
        if (!prefixMatch) {
            return false;
        }
        if (method == null || method.isBlank()) {
            return true;
        }
        String normalizedMethod = method.trim().toUpperCase();
        return "OPTIONS".equals(normalizedMethod) || allowedMethods.contains(normalizedMethod);
    }

    public String resolveUpstreamUrl(String requestPath) {
        String base = upstreamUri.endsWith("/") ? upstreamUri.substring(0, upstreamUri.length() - 1) : upstreamUri;
        String cleanPath = (requestPath == null || requestPath.isBlank()) ? "/" : requestPath.trim();
        if (!cleanPath.startsWith("/")) {
            cleanPath = "/" + cleanPath;
        }
        if (!stripPrefix) {
            return base + cleanPath;
        }
        if (cleanPath.equals(pathPrefix)) {
            return base + "/";
        }
        String prefixWithSlash = pathPrefix.endsWith("/") ? pathPrefix : pathPrefix + "/";
        if (cleanPath.startsWith(prefixWithSlash)) {
            String remainder = cleanPath.substring(prefixWithSlash.length() - 1);
            return base + remainder;
        }
        return base + cleanPath;
    }

    private static String normalizePathPrefix(String rawPrefix) {
        String trimmed = requireNonBlank(rawPrefix, "pathPrefix");
        String withLeadingSlash = trimmed.startsWith("/") ? trimmed : "/" + trimmed;
        if (withLeadingSlash.length() > 1 && withLeadingSlash.endsWith("/")) {
            return withLeadingSlash.substring(0, withLeadingSlash.length() - 1);
        }
        return withLeadingSlash;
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