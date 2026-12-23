package com.cavescraps.bastion.notification.client;

public class NotificationServiceException extends RuntimeException {

    private final int upstreamStatus;

    public NotificationServiceException(String message, int upstreamStatus, Throwable cause) {
        super(message, cause);
        this.upstreamStatus = upstreamStatus;
    }

    public int upstreamStatus() {
        return upstreamStatus;
    }
}
