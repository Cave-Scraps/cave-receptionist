package com.cavescraps.bastion.web.error;

import com.cavescraps.bastion.audit.domain.exception.AuditPersistenceException;
import com.cavescraps.bastion.notification.client.NotificationServiceException;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.JacksonException;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);
    private static final String CORRELATION_HEADER = "X-Correlation-Id";

    private final Clock clock;

    public GlobalExceptionHandler(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @ExceptionHandler(AuditPersistenceException.class)
    public ResponseEntity<ApiErrorResponse> handleAuditPersistence(
            AuditPersistenceException ex,
            HttpServletRequest request
    ) {
        log.error("Audit persistence error on path {}", request.getRequestURI(), ex);
        return buildError(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "AUDIT_PERSISTENCE_ERROR",
                "Failed to persist or query audit records",
                List.of(),
                request
        );
    }

    @ExceptionHandler(NotificationServiceException.class)
    public ResponseEntity<ApiErrorResponse> handleNotificationService(
            NotificationServiceException ex,
            HttpServletRequest request
    ) {
        log.error("Notification service request failed on path {}", request.getRequestURI(), ex);
        HttpStatus status = ex.upstreamStatus() == HttpStatus.TOO_MANY_REQUESTS.value()
                ? HttpStatus.TOO_MANY_REQUESTS
                : HttpStatus.BAD_GATEWAY;
        return buildError(
                status,
                "NOTIFICATION_SERVICE_ERROR",
                status == HttpStatus.TOO_MANY_REQUESTS
                        ? "Notification service rate limit reached"
                        : "Notification service is unavailable",
                List.of(),
                request
        );
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiErrorResponse> handleValidation(
            MethodArgumentNotValidException ex,
            HttpServletRequest request
    ) {
        List<String> details = ex.getBindingResult().getFieldErrors().stream()
                .map(this::formatFieldError)
                .toList();
        return buildError(
                HttpStatus.BAD_REQUEST,
                "VALIDATION_FAILED",
                "Request validation failed",
                details,
                request
        );
    }

    @ExceptionHandler({HttpMessageNotReadableException.class, JacksonException.class})
    public ResponseEntity<ApiErrorResponse> handleUnreadablePayload(
            Exception ex,
            HttpServletRequest request
    ) {
        return buildError(
                HttpStatus.BAD_REQUEST,
                "INVALID_REQUEST_PAYLOAD",
                "Malformed or unreadable request payload",
                List.of(),
                request
        );
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ApiErrorResponse> handleIllegalArgument(
            IllegalArgumentException ex,
            HttpServletRequest request
    ) {
        String message = (ex.getMessage() == null || ex.getMessage().isBlank())
                ? "Invalid request parameter"
                : ex.getMessage();
        return buildError(
                HttpStatus.BAD_REQUEST,
                "INVALID_ARGUMENT",
                message,
                List.of(),
                request
        );
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<ApiErrorResponse> handleResponseStatus(
            ResponseStatusException ex,
            HttpServletRequest request
    ) {
        HttpStatus status = HttpStatus.resolve(ex.getStatusCode().value());
        HttpStatus effectiveStatus = (status != null) ? status : HttpStatus.INTERNAL_SERVER_ERROR;
        String reason = (ex.getReason() != null && !ex.getReason().isBlank())
                ? ex.getReason()
                : effectiveStatus.getReasonPhrase();
        return buildError(
                effectiveStatus,
                effectiveStatus.name(),
                reason,
                List.of(),
                request
        );
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiErrorResponse> handleUnexpected(
            Exception ex,
            HttpServletRequest request
    ) {
        log.error("Unhandled exception on path {}", request.getRequestURI(), ex);
        return buildError(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "INTERNAL_SERVER_ERROR",
                "An unexpected error occurred",
                List.of(),
                request
        );
    }

    private ResponseEntity<ApiErrorResponse> buildError(
            HttpStatus status,
            String code,
            String message,
            List<String> details,
            HttpServletRequest request
    ) {
        Instant now = Instant.now(clock);
        String correlationId = resolveCorrelationId(request);
        ApiErrorResponse body = new ApiErrorResponse(
                now,
                status.value(),
                status.getReasonPhrase(),
                code,
                message,
                request.getRequestURI(),
                correlationId,
                details
        );
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(status);
        if (correlationId != null) {
            builder.header(CORRELATION_HEADER, correlationId);
        }
        return builder.body(body);
    }

    private String resolveCorrelationId(HttpServletRequest request) {
        String fromAttr = (String) request.getAttribute(CORRELATION_HEADER);
        if (fromAttr != null && !fromAttr.isBlank()) {
            return fromAttr.trim();
        }
        String fromHeader = request.getHeader(CORRELATION_HEADER);
        if (fromHeader != null && !fromHeader.isBlank()) {
            return fromHeader.trim();
        }
        String fromMdc = MDC.get(CORRELATION_HEADER);
        return (fromMdc != null && !fromMdc.isBlank()) ? fromMdc.trim() : null;
    }

    private String formatFieldError(FieldError error) {
        String defaultMsg = (error.getDefaultMessage() == null) ? "invalid value" : error.getDefaultMessage();
        return error.getField() + ": " + defaultMsg;
    }
}