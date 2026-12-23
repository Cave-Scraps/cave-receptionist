package com.cavescraps.bastion.notification.client;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.client.MultipartBodyBuilder;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

@Component
public class NotificationServiceClient {

    private final RestClient restClient;

    public NotificationServiceClient(
            @Value("${cavescraps.notification.base-url:http://localhost:8083}") String baseUrl
    ) {
        String normalizedBaseUrl = requireNonBlank(baseUrl, "notification base URL").replaceAll("/+$", "");

        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(3000);
        requestFactory.setReadTimeout(10000);
        this.restClient = RestClient.builder()
                .baseUrl(normalizedBaseUrl)
                .requestFactory(requestFactory)
                .build();
    }

    public OtpReceipt sendOtp(String tenantId, String appId, String destination, String purpose) {
        String normalizedTarget = requireNonBlank(destination, "destination");
        OtpSendRequest request = new OtpSendRequest(
                normalizedTarget.contains("@") ? "EMAIL" : "SMS",
                normalizedTarget,
                requireNonBlank(purpose, "purpose"),
                null,
                Map.of()
        );
        OtpReceipt response = post(
                "/v1/notifications/otp/send",
                request,
                new NotificationContext(tenantId, appId, null, List.of()),
                UUID.randomUUID().toString(),
                OtpReceipt.class
        );
        return Objects.requireNonNull(response, "Notification service returned an empty OTP response");
    }

    public boolean verifyOtp(
            String tenantId,
            String appId,
            String destination,
            String purpose,
            String otp
    ) {
        OtpVerifyResponse response = post(
                "/v1/notifications/otp/verify",
                new OtpVerifyRequest(
                        requireNonBlank(destination, "destination").contains("@") ? "EMAIL" : "SMS",
                        destination,
                        purpose,
                        otp
                ),
                new NotificationContext(tenantId, appId, null, List.of()),
                null,
                OtpVerifyResponse.class
        );
        return Objects.requireNonNull(response, "Notification service returned an empty OTP verification response")
                .verified();
    }

    public DispatchResult sendSms(
            NotificationContext context,
            String to,
            String body,
            String idempotencyKey
    ) {
        return post("/v1/notifications/sms",
                new SmsRequest(to, body, null, null, Map.of()),
                context, requireNonBlank(idempotencyKey, "idempotencyKey"), DispatchResult.class);
    }

    public DispatchResult sendWhatsApp(
            NotificationContext context,
            String to,
            String text,
            String idempotencyKey
    ) {
        return post("/v1/notifications/whatsapp",
                new WhatsAppRequest(to, text, null, null, null, Map.of()),
                context, requireNonBlank(idempotencyKey, "idempotencyKey"), DispatchResult.class);
    }

    public DispatchResult sendEmail(
            NotificationContext context,
            List<String> to,
            String subject,
            String body,
            String idempotencyKey
    ) {
        MultipartBodyBuilder multipart = new MultipartBodyBuilder();
        multipart.part("request",
                new EmailRequest(to, List.of(), List.of(), subject, null, null, Map.of(), body))
                .contentType(MediaType.APPLICATION_JSON);
        return post("/v1/notifications/email",
                multipart.build(), context, requireNonBlank(idempotencyKey, "idempotencyKey"),
                MediaType.MULTIPART_FORM_DATA, DispatchResult.class);
    }

    public DispatchResult sendPush(
            NotificationContext context,
            String targetType,
            List<String> targets,
            String title,
            String body,
            Map<String, String> data,
            String idempotencyKey
    ) {
        return post("/v1/notifications/push",
                new PushRequest(targetType, targets, title, body, data),
                context, requireNonBlank(idempotencyKey, "idempotencyKey"), DispatchResult.class);
    }

    private <T> T post(
            String path,
            Object body,
            NotificationContext context,
            String idempotencyKey,
            Class<T> responseType
    ) {
        return post(path, body, context, idempotencyKey, null, responseType);
    }

    private <T> T post(
            String path,
            Object body,
            NotificationContext context,
            String idempotencyKey,
            MediaType contentType,
            Class<T> responseType
    ) {
        Objects.requireNonNull(context, "context must not be null");
        try {
            return restClient.post()
                    .uri(path)
                    .headers(headers -> {
                        headers.set("X-Tenant-Id", requireNonBlank(context.tenantId(), "tenantId"));
                        headers.set("X-App-Id", requireNonBlank(context.appId(), "appId"));
                        if (context.userId() != null && !context.userId().isBlank()) {
                            headers.set("X-User-Id", context.userId().trim());
                        }
                        if (context.roles() != null && !context.roles().isEmpty()) {
                            headers.set("X-User-Roles", context.roles().stream()
                                    .filter(Objects::nonNull)
                                    .map(String::trim)
                                    .filter(role -> !role.isEmpty())
                                    .collect(Collectors.joining(",")));
                        }
                        if (idempotencyKey != null) {
                            headers.set("Idempotency-Key", requireNonBlank(idempotencyKey, "idempotencyKey"));
                        }
                        if (contentType != null) {
                            headers.setContentType(contentType);
                        }
                    })
                    .body(body)
                    .retrieve()
                    .body(responseType);
        } catch (RestClientResponseException ex) {
            throw new NotificationServiceException(
                    "Notification service returned HTTP " + ex.getStatusCode().value(),
                    ex.getStatusCode().value(),
                    ex
            );
        } catch (ResourceAccessException ex) {
            throw new NotificationServiceException("Notification service is unavailable", 502, ex);
        } catch (org.springframework.web.client.RestClientException ex) {
            throw new NotificationServiceException("Notification service request failed", 502, ex);
        }
    }

    private static String requireNonBlank(String value, String field) {
        Objects.requireNonNull(value, field + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return trimmed;
    }

    public record NotificationContext(String tenantId, String appId, String userId, List<String> roles) {
        public NotificationContext {
            roles = roles == null ? List.of() : List.copyOf(roles);
        }
    }

    public record OtpReceipt(UUID otpId, java.time.Instant expiresAt, long resendAvailableInSeconds,
                             int resendsRemaining, String otp) {}

    public record DispatchResult(String channel, String status, List<String> messageIds,
                                 int accepted, int failed, java.time.Instant dispatchedAt) {}

    private record OtpSendRequest(String channel, String target, String purpose, String templateName,
                                  Map<String, Object> variables) {}

    private record OtpVerifyRequest(String channel, String target, String purpose, String otp) {}

    private record OtpVerifyResponse(boolean verified, UUID otpId) {}

    private record SmsRequest(String to, String body, String templateName, String inlineTemplate,
                              Map<String, Object> variables) {}

    private record WhatsAppRequest(String to, String text, String templateName, String inlineTemplate,
                                   String languageCode, Map<String, Object> variables) {}

    private record EmailRequest(List<String> to, List<String> cc, List<String> bcc, String subject,
                                String templateName, String inlineTemplate, Map<String, Object> variables,
                                String body) {}

    private record PushRequest(String targetType, List<String> targets, String title, String body,
                               Map<String, String> data) {}
}
