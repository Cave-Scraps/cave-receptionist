package com.cavescraps.bastion.config;

import com.cavescraps.bastion.web.filter.BearerTokenAuthenticationFilter;
import com.cavescraps.bastion.web.filter.CorrelationIdFilter;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import org.slf4j.MDC;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    private final CorrelationIdFilter correlationIdFilter;
    private final BearerTokenAuthenticationFilter bearerTokenAuthenticationFilter;
    private final JsonMapper jsonMapper;
    private final Clock clock;

    public SecurityConfig(
            CorrelationIdFilter correlationIdFilter,
            BearerTokenAuthenticationFilter bearerTokenAuthenticationFilter,
            JsonMapper jsonMapper,
            Clock clock
    ) {
        this.correlationIdFilter = Objects.requireNonNull(
                correlationIdFilter, "correlationIdFilter must not be null");
        this.bearerTokenAuthenticationFilter = Objects.requireNonNull(
                bearerTokenAuthenticationFilter, "bearerTokenAuthenticationFilter must not be null");
        this.jsonMapper = Objects.requireNonNull(jsonMapper, "jsonMapper must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .cors(Customizer.withDefaults())
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                        .requestMatchers("/actuator/health", "/actuator/info").permitAll()
                        .requestMatchers(HttpMethod.GET, "/oauth2/authorize").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/auth/service/users/*/contact").permitAll()
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/auth/login",
                                "/api/auth/otp/request",
                                "/api/auth/otp/verify",
                                "/api/auth/register",
                                "/api/auth/refresh",
                                "/api/auth/revoke",
                                "/oauth2/authorize",
                                "/oauth2/login",
                                "/oauth2/token",
                                /* Swagger */
                                "/swagger-ui.html",
                                "/swagger-ui/**",
                                "/v3/api-docs/**"
                        ).permitAll()
                        .requestMatchers("/api/audit/**")
                        .hasAnyRole("ADMIN", "AUDITOR", "SECURITY_ADMIN")
                        .requestMatchers("/gateway/**")
                        .authenticated()
                        .anyRequest()
                        .authenticated()
                )
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint((request, response, authException) ->
                                writeErrorResponse(
                                        request,
                                        response,
                                        HttpStatus.UNAUTHORIZED,
                                        "UNAUTHORIZED",
                                        "Authentication is required to access this resource"
                                ))
                        .accessDeniedHandler((request, response, accessDeniedException) ->
                                writeErrorResponse(
                                        request,
                                        response,
                                        HttpStatus.FORBIDDEN,
                                        "FORBIDDEN",
                                        "You do not have permission to access this resource"
                                ))
                )
                .addFilterBefore(correlationIdFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(bearerTokenAuthenticationFilter, CorrelationIdFilter.class);

        return http.build();
    }

    private void writeErrorResponse(
            jakarta.servlet.http.HttpServletRequest request,
            jakarta.servlet.http.HttpServletResponse response,
            HttpStatus status,
            String code,
            String message
    ) throws java.io.IOException {
        String correlationId = resolveCorrelationId(request);
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        if (correlationId != null) {
            response.setHeader(CorrelationIdFilter.CORRELATION_ID_HEADER, correlationId);
        }

        SecurityErrorBody payload = new SecurityErrorBody(
                Instant.now(clock),
                status.value(),
                status.getReasonPhrase(),
                code,
                message,
                request.getRequestURI(),
                correlationId
        );

        try {
            response.getWriter().write(jsonMapper.writeValueAsString(payload));
        } catch (JacksonException ignored) {
            response.getWriter().write("{\"code\":\"" + code + "\"}");
        }
    }

    private String resolveCorrelationId(jakarta.servlet.http.HttpServletRequest request) {
        Object attr = request.getAttribute(CorrelationIdFilter.CORRELATION_ID_ATTRIBUTE);
        if (attr instanceof String s && !s.isBlank()) {
            return s.trim();
        }
        String header = request.getHeader(CorrelationIdFilter.CORRELATION_ID_HEADER);
        if (header != null && !header.isBlank()) {
            return header.trim();
        }
        String mdc = MDC.get(CorrelationIdFilter.MDC_KEY);
        return (mdc != null && !mdc.isBlank()) ? mdc.trim() : null;
    }

    private record SecurityErrorBody(
            Instant timestamp,
            int status,
            String error,
            String code,
            String message,
            String path,
            String correlationId
    ) {
    }
}