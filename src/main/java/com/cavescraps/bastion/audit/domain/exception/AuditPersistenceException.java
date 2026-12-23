package com.cavescraps.bastion.audit.domain.exception;

public class AuditPersistenceException extends RuntimeException {

    public AuditPersistenceException(String message) {
        super(message);
    }

    public AuditPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}