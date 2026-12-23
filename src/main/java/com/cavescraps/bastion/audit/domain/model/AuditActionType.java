package com.cavescraps.bastion.audit.domain.model;

public enum AuditActionType {
    LOGIN,
    LOGOUT,
    TOKEN_REFRESH,
    TOKEN_REVOKED,
    GATEWAY_REQUEST,
    ACCESS_DENIED,
    RATE_LIMITED
}