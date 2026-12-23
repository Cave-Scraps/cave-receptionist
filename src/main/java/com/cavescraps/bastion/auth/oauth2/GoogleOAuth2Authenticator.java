package com.cavescraps.bastion.auth.oauth2;

import com.cavescraps.bastion.auth.domain.exception.AuthenticationFailedException;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class GoogleOAuth2Authenticator {

    private static final Pattern SUB_PATTERN = Pattern.compile("\"sub\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("\"email\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern ID_TOKEN_PATTERN = Pattern.compile("\"id_token\"\\s*:\\s*\"([^\"]+)\"");

    private final HttpClient httpClient;
    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;

    public GoogleOAuth2Authenticator(
            @Value("${bastion.oauth2.google.client-id:}") String clientId,
            @Value("${bastion.oauth2.google.client-secret:}") String clientSecret,
            @Value("${bastion.oauth2.google.redirect-uri:}") String redirectUri
    ) {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        this.clientId = clientId == null ? "" : clientId.trim();
        this.clientSecret = clientSecret == null ? "" : clientSecret.trim();
        this.redirectUri = redirectUri == null ? "" : redirectUri.trim();
    }

    public record VerifiedGoogleIdentity(String subject, String email) {
        public VerifiedGoogleIdentity {
            Objects.requireNonNull(subject, "subject must not be null");
            if (subject.isBlank()) {
                throw new IllegalArgumentException("subject must not be blank");
            }
        }
    }

    /**
     * Verifies a Google ID token sent directly by a mobile or SPA client.
     */
    public VerifiedGoogleIdentity verifyIdToken(String idToken) {
        if (idToken == null || idToken.isBlank()) {
            throw new AuthenticationFailedException("Google ID token must not be blank");
        }
        try {
            URI uri = URI.create(
                    "https://oauth2.googleapis.com/tokeninfo?id_token="
                            + URLEncoder.encode(idToken.trim(), StandardCharsets.UTF_8)
            );
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new AuthenticationFailedException("Google ID token verification failed");
            }
            String body = response.body();
            if (!clientId.isEmpty() && !body.contains("\"aud\": \"" + clientId + "\"") && !body.contains("\"aud\":\"" + clientId + "\"")) {
                throw new AuthenticationFailedException("Google ID token audience mismatch");
            }
            String sub = extractJsonString(body, SUB_PATTERN)
                    .orElseThrow(() -> new AuthenticationFailedException("Missing Google subject claim"));
            String email = extractJsonString(body, EMAIL_PATTERN).orElse(null);
            return new VerifiedGoogleIdentity(sub, email);
        } catch (AuthenticationFailedException ex) {
            throw ex;
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new AuthenticationFailedException("Unable to verify Google ID token", ex);
        }
    }

    /**
     * Exchanges a web OAuth2 authorization code for tokens and verifies the resulting Google ID token.
     */
    public VerifiedGoogleIdentity exchangeAuthorizationCode(String authorizationCode) {
        if (authorizationCode == null || authorizationCode.isBlank()) {
            throw new AuthenticationFailedException("Authorization code must not be blank");
        }
        if (clientId.isEmpty() || clientSecret.isEmpty() || redirectUri.isEmpty()) {
            throw new IllegalStateException("Google OAuth2 client-id, client-secret, and redirect-uri must be configured");
        }
        try {
            String formBody = "code=" + encode(authorizationCode.trim())
                    + "&client_id=" + encode(clientId)
                    + "&client_secret=" + encode(clientSecret)
                    + "&redirect_uri=" + encode(redirectUri)
                    + "&grant_type=authorization_code";

            HttpRequest request = HttpRequest.newBuilder(URI.create("https://oauth2.googleapis.com/token"))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .timeout(Duration.ofSeconds(5))
                    .POST(HttpRequest.BodyPublishers.ofString(formBody))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new AuthenticationFailedException("Google authorization code exchange failed");
            }

            String idToken = extractJsonString(response.body(), ID_TOKEN_PATTERN)
                    .orElseThrow(() -> new AuthenticationFailedException("Missing id_token in Google token response"));
            return verifyIdToken(idToken);
        } catch (AuthenticationFailedException ex) {
            throw ex;
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new AuthenticationFailedException("Unable to exchange Google authorization code", ex);
        }
    }

    private static String encode(String val) {
        return URLEncoder.encode(val, StandardCharsets.UTF_8);
    }

    private static java.util.Optional<String> extractJsonString(String json, Pattern pattern) {
        Matcher matcher = pattern.matcher(json);
        if (matcher.find()) {
            return java.util.Optional.ofNullable(matcher.group(1));
        }
        return java.util.Optional.empty();
    }
}