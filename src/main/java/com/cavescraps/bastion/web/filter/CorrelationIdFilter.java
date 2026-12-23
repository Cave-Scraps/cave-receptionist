package com.cavescraps.bastion.web.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class CorrelationIdFilter extends OncePerRequestFilter {

    public static final String CORRELATION_ID_HEADER = "X-Correlation-Id";
    public static final String CORRELATION_ID_ATTRIBUTE = "X-Correlation-Id";
    public static final String MDC_KEY = "X-Correlation-Id";

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String correlationId = resolveOrGenerate(request.getHeader(CORRELATION_ID_HEADER));
        String previousMdcValue = MDC.get(MDC_KEY);

        request.setAttribute(CORRELATION_ID_ATTRIBUTE, correlationId);
        response.setHeader(CORRELATION_ID_HEADER, correlationId);
        MDC.put(MDC_KEY, correlationId);

        try {
            filterChain.doFilter(request, response);
        } finally {
            if (previousMdcValue != null) {
                MDC.put(MDC_KEY, previousMdcValue);
            } else {
                MDC.remove(MDC_KEY);
            }
        }
    }

    private String resolveOrGenerate(String incomingHeader) {
        if (incomingHeader != null && !incomingHeader.isBlank()) {
            return incomingHeader.trim();
        }
        return UUID.randomUUID().toString();
    }
}