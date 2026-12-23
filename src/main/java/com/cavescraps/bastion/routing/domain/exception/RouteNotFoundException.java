package com.cavescraps.bastion.routing.domain.exception;

import java.util.Objects;

public class RouteNotFoundException extends RuntimeException {

    private final String method;
    private final String path;

    public RouteNotFoundException(String method, String path) {
        this(method, path, "No route configured for " + normalize(method, "method") + " " + normalize(path, "path"), null);
    }

    public RouteNotFoundException(String method, String path, String message) {
        this(method, path, message, null);
    }

    public RouteNotFoundException(String method, String path, String message, Throwable cause) {
        super(message, cause);
        this.method = normalize(method, "method").toUpperCase();
        this.path = normalize(path, "path");
    }

    public String getMethod() {
        return method;
    }

    public String getPath() {
        return path;
    }

    private static String normalize(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }
}