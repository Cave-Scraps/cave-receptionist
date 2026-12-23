package com.cavescraps.bastion.web.error;

import java.time.Instant;
import java.util.List;

public record ApiErrorResponse(
        Instant timestamp,
        int status,
        String error,
        String code,
        String message,
        String path,
        String correlationId,
        List<String> details
) {

    public ApiErrorResponse {
        details = (details == null) ? List.of() : List.copyOf(details);
    }

    public static ApiErrorResponse of(
            Instant timestamp,
            int status,
            String error,
            String code,
            String message,
            String path,
            String correlationId
    ) {
        return new ApiErrorResponse(
                timestamp,
                status,
                error,
                code,
                message,
                path,
                correlationId,
                List.of()
        );
    }
}