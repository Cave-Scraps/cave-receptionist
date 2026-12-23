package com.cavescraps.bastion.token.application;

import com.cavescraps.bastion.token.api.TokenFacade;
import com.cavescraps.bastion.token.api.dto.IssueTokenCommand;
import com.cavescraps.bastion.token.api.dto.RefreshTokenCommand;
import com.cavescraps.bastion.token.api.dto.TokenClaimsDto;
import com.cavescraps.bastion.token.api.dto.TokenPairResponse;
import com.cavescraps.bastion.token.domain.exception.InvalidTokenException;
import com.cavescraps.bastion.token.domain.exception.TokenExpiredException;
import com.cavescraps.bastion.token.domain.model.TokenClaims;
import com.cavescraps.bastion.token.infrastructure.config.TokenProperties;
import com.cavescraps.bastion.token.infrastructure.crypto.RsaKeyProvider;
import com.cavescraps.bastion.token.infrastructure.store.RefreshTokenStore;
import com.cavescraps.bastion.token.infrastructure.store.RefreshTokenStore.StoredRefreshToken;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

@Service
public class TokenServiceImpl implements TokenFacade {

    private static final String CLAIM_TENANT_ID = "tenant_id";
    private static final String CLAIM_APP_ID = "app_id";
    private static final String CLAIM_ROLES = "roles";
    private static final Base64.Encoder BASE64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder BASE64_URL_DECODER = Base64.getUrlDecoder();
    private static final Pattern STRING_LITERAL_PATTERN = Pattern.compile("\"((?:\\\\.|[^\"\\\\])*)\"");

    private final RsaKeyProvider keyProvider;
    private final RefreshTokenStore refreshTokenStore;
    private final TokenProperties properties;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    public TokenServiceImpl(
            RsaKeyProvider keyProvider,
            RefreshTokenStore refreshTokenStore,
            TokenProperties properties,
            Clock clock
    ) {
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider must not be null");
        this.refreshTokenStore = Objects.requireNonNull(refreshTokenStore, "refreshTokenStore must not be null");
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @Override
    public TokenPairResponse issueTokens(IssueTokenCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = Instant.now(clock);
        UUID familyId = UUID.randomUUID();
        return mintPair(
                command.userId(),
                command.tenantId(),
                command.appId(),
                command.roles(),
                familyId,
                now
        );
    }

    @Override
    public TokenPairResponse refreshTokens(RefreshTokenCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = Instant.now(clock);
        StoredRefreshToken stored = refreshTokenStore.consumeForRotation(
                command.refreshToken(),
                command.tenantId(),
                command.appId()
        );
        return mintPair(
                stored.userId(),
                stored.tenantId(),
                stored.appId(),
                stored.roles(),
                stored.familyId(),
                now
        );
    }

    @Override
    public TokenClaimsDto parseAndValidateAccessToken(String accessToken) {
        if (accessToken == null || accessToken.isBlank()) {
            throw new InvalidTokenException("Access token must not be blank");
        }

        String[] parts = accessToken.trim().split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw new InvalidTokenException("Malformed JWT structure");
        }

        Map<String, Object> header = parseJsonObject(decodeBase64Url(parts[0], "header"));
        String alg = asString(header.get("alg"));
        if (!"RS256".equals(alg)) {
            throw new InvalidTokenException("Unsupported JWT signing algorithm: " + alg);
        }

        String kid = asString(header.get("kid"));
        RSAPublicKey publicKey = keyProvider.findPublicKey(kid)
                .orElseThrow(() -> new InvalidTokenException("Unknown or missing JWT key id: " + kid));

        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        byte[] signatureBytes = decodeBase64Url(parts[2], "signature");
        verifyRs256Signature(signingInput, signatureBytes, publicKey);

        Map<String, Object> payload = parseJsonObject(decodeBase64Url(parts[1], "payload"));

        String issuer = asString(payload.get("iss"));
        if (!properties.getIssuer().equals(issuer)) {
            throw new InvalidTokenException("Invalid JWT issuer");
        }

        if (!hasExpectedAudience(payload.get("aud"), properties.getAudience())) {
            throw new InvalidTokenException("Invalid JWT audience");
        }

        UUID tokenId = parseUuidClaim(payload.get("jti"), "jti");
        UUID userId = parseUuidClaim(payload.get("sub"), "sub");
        String tenantId = requireNonBlankString(asString(payload.get(CLAIM_TENANT_ID)), CLAIM_TENANT_ID);
        String appId = requireNonBlankString(asString(payload.get(CLAIM_APP_ID)), CLAIM_APP_ID);
        Set<String> roles = extractRoles(payload.get(CLAIM_ROLES));
        Instant issuedAt = parseEpochSecondsClaim(payload.get("iat"), "iat");
        Instant expiresAt = parseEpochSecondsClaim(payload.get("exp"), "exp");

        TokenClaims claims = new TokenClaims(tokenId, userId, tenantId, appId, roles, issuedAt, expiresAt);
        Instant now = Instant.now(clock);
        claims.validateActiveAt(now);

        return toClaimsDto(claims);
    }

    @Override
    public boolean revokeRefreshToken(String tenantId, String appId, String refreshToken) {
        return refreshTokenStore.revokeToken(tenantId, appId, refreshToken);
    }

    private TokenPairResponse mintPair(
            UUID userId,
            String tenantId,
            String appId,
            Set<String> roles,
            UUID familyId,
            Instant now
    ) {
        UUID tokenId = UUID.randomUUID();
        Instant expiresAt = now.plus(properties.getAccessTokenTtl());

        TokenClaims claims = new TokenClaims(tokenId, userId, tenantId, appId, roles, now, expiresAt);
        String accessToken = signAccessJwt(claims);

        String refreshToken = generateOpaqueRefreshToken();
        Instant refreshExpiresAt = now.plus(properties.getRefreshTokenTtl());
        refreshTokenStore.saveNewToken(
                refreshToken,
                claims.getTenantId(),
                claims.getAppId(),
                claims.getUserId(),
                familyId,
                claims.getRoles(),
                refreshExpiresAt
        );

        long expiresInSeconds = Math.max(1L, Duration.between(now, expiresAt).getSeconds());
        return TokenPairResponse.bearer(accessToken, expiresInSeconds, refreshToken);
    }

    private String signAccessJwt(TokenClaims claims) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "RS256");
        header.put("typ", "JWT");
        header.put("kid", keyProvider.getActiveKeyId());

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", properties.getIssuer());
        payload.put("aud", properties.getAudience());
        payload.put("sub", claims.getUserId().toString());
        payload.put("jti", claims.getTokenId().toString());
        payload.put(CLAIM_TENANT_ID, claims.getTenantId());
        payload.put(CLAIM_APP_ID, claims.getAppId());
        payload.put(CLAIM_ROLES, List.copyOf(claims.getRoles()));
        payload.put("iat", claims.getIssuedAt().getEpochSecond());
        payload.put("exp", claims.getExpiresAt().getEpochSecond());

        String encodedHeader = BASE64_URL_ENCODER.encodeToString(
                toJsonObject(header).getBytes(StandardCharsets.UTF_8)
        );
        String encodedPayload = BASE64_URL_ENCODER.encodeToString(
                toJsonObject(payload).getBytes(StandardCharsets.UTF_8)
        );
        String signingInput = encodedHeader + "." + encodedPayload;
        byte[] signature = signRs256(signingInput.getBytes(StandardCharsets.US_ASCII), keyProvider.getPrivateKey());
        String encodedSignature = BASE64_URL_ENCODER.encodeToString(signature);

        return signingInput + "." + encodedSignature;
    }

    private String generateOpaqueRefreshToken() {
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        return "bst_rt_" + BASE64_URL_ENCODER.encodeToString(randomBytes);
    }

    private byte[] signRs256(byte[] data, RSAPrivateKey privateKey) {
        try {
            Signature signer = Signature.getInstance("SHA256withRSA");
            signer.initSign(privateKey);
            signer.update(data);
            return signer.sign();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to sign JWT with RS256", ex);
        }
    }

    private void verifyRs256Signature(byte[] data, byte[] signature, RSAPublicKey publicKey) {
        try {
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(publicKey);
            verifier.update(data);
            if (!verifier.verify(signature)) {
                throw new InvalidTokenException("Invalid JWT signature");
            }
        } catch (GeneralSecurityException ex) {
            throw new InvalidTokenException("Unable to verify JWT signature", ex);
        }
    }

    private byte[] decodeBase64Url(String value, String segmentName) {
        try {
            return BASE64_URL_DECODER.decode(value);
        } catch (IllegalArgumentException ex) {
            throw new InvalidTokenException("Invalid Base64URL encoding in JWT " + segmentName, ex);
        }
    }

    private boolean hasExpectedAudience(Object audClaim, String expectedAudience) {
        if (audClaim instanceof String audStr) {
            return expectedAudience.equals(audStr);
        }
        if (audClaim instanceof Collection<?> audList) {
            return audList.stream().anyMatch(item -> expectedAudience.equals(asString(item)));
        }
        return false;
    }

    private UUID parseUuidClaim(Object raw, String claimName) {
        String str = asString(raw);
        if (str == null || str.isBlank()) {
            throw new InvalidTokenException("Missing or invalid UUID claim: " + claimName);
        }
        try {
            return UUID.fromString(str.trim());
        } catch (IllegalArgumentException ex) {
            throw new InvalidTokenException("Malformed UUID in claim: " + claimName, ex);
        }
    }

    private Instant parseEpochSecondsClaim(Object raw, String claimName) {
        if (raw instanceof Number num) {
            return Instant.ofEpochSecond(num.longValue());
        }
        String str = asString(raw);
        if (str != null && !str.isBlank()) {
            try {
                return Instant.ofEpochSecond(Long.parseLong(str.trim()));
            } catch (NumberFormatException ex) {
                throw new InvalidTokenException("Invalid epoch timestamp in claim: " + claimName, ex);
            }
        }
        throw new InvalidTokenException("Missing or invalid timestamp claim: " + claimName);
    }

    private Set<String> extractRoles(Object rawRoles) {
        Set<String> result = new LinkedHashSet<>();
        if (rawRoles instanceof Collection<?> collection) {
            for (Object item : collection) {
                String role = asString(item);
                if (role != null && !role.isBlank()) {
                    result.add(role.trim().toUpperCase());
                }
            }
        } else if (rawRoles instanceof String str && !str.isBlank()) {
            for (String token : str.split(",")) {
                if (!token.isBlank()) {
                    result.add(token.trim().toUpperCase());
                }
            }
        }
        return result;
    }

    private String requireNonBlankString(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new InvalidTokenException("Missing required claim: " + fieldName);
        }
        return value.trim();
    }

    private static String asString(Object value) {
        return value == null ? null : value.toString();
    }

    private static TokenClaimsDto toClaimsDto(TokenClaims claims) {
        return new TokenClaimsDto(
                claims.getTokenId(),
                claims.getUserId(),
                claims.getTenantId(),
                claims.getAppId(),
                claims.getRoles(),
                claims.getIssuedAt(),
                claims.getExpiresAt()
        );
    }

    // Minimal deterministic JSON object serializer/parser for flat JWT header & claims
    private static String toJsonObject(Map<String, Object> map) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            sb.append(escapeJsonString(entry.getKey())).append(':').append(toJsonValue(entry.getValue()));
        }
        sb.append('}');
        return sb.toString();
    }

    private static String toJsonValue(Object value) {
        if (value == null) {
            return "null";
        }
        if (value instanceof Number || value instanceof Boolean) {
            return value.toString();
        }
        if (value instanceof Collection<?> col) {
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (Object item : col) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append(toJsonValue(item));
            }
            sb.append(']');
            return sb.toString();
        }
        return escapeJsonString(value.toString());
    }

    private static String escapeJsonString(String raw) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static Map<String, Object> parseJsonObject(byte[] jsonBytes) {
        String json = new String(jsonBytes, StandardCharsets.UTF_8).trim();
        if (!json.startsWith("{") || !json.endsWith("}")) {
            throw new InvalidTokenException("JWT segment must be a JSON object");
        }
        String body = json.substring(1, json.length() - 1).trim();
        Map<String, Object> result = new LinkedHashMap<>();
        if (body.isEmpty()) {
            return result;
        }

        for (String entry : splitTopLevel(body, ',')) {
            int colonIdx = indexOfTopLevelColon(entry);
            if (colonIdx <= 0) {
                throw new InvalidTokenException("Malformed JSON entry in JWT");
            }
            String keyPart = entry.substring(0, colonIdx).trim();
            String valPart = entry.substring(colonIdx + 1).trim();
            String key = unescapeJsonString(keyPart);
            result.put(key, parseJsonValue(valPart));
        }
        return result;
    }

    private static Object parseJsonValue(String raw) {
        if ("null".equals(raw)) {
            return null;
        }
        if ("true".equals(raw)) {
            return Boolean.TRUE;
        }
        if ("false".equals(raw)) {
            return Boolean.FALSE;
        }
        if (raw.startsWith("\"") && raw.endsWith("\"")) {
            return unescapeJsonString(raw);
        }
        if (raw.startsWith("[") && raw.endsWith("]")) {
            String inner = raw.substring(1, raw.length() - 1).trim();
            if (inner.isEmpty()) {
                return List.of();
            }
            return splitTopLevel(inner, ',').stream()
                    .map(String::trim)
                    .map(TokenServiceImpl::parseJsonValue)
                    .toList();
        }
        try {
            if (raw.contains(".") || raw.contains("e") || raw.contains("E")) {
                return Double.parseDouble(raw);
            }
            return Long.parseLong(raw);
        } catch (NumberFormatException ex) {
            throw new InvalidTokenException("Unsupported JSON token value: " + raw, ex);
        }
    }

    private static List<String> splitTopLevel(String input, char delimiter) {
        List<String> parts = new java.util.ArrayList<>();
        boolean inQuotes = false;
        boolean escaped = false;
        int bracketDepth = 0;
        int braceDepth = 0;
        int start = 0;

        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (c == '\\') {
                escaped = true;
                continue;
            }
            if (c == '"') {
                inQuotes = !inQuotes;
                continue;
            }
            if (!inQuotes) {
                if (c == '[') bracketDepth++;
                else if (c == ']') bracketDepth--;
                else if (c == '{') braceDepth++;
                else if (c == '}') braceDepth--;
                else if (c == delimiter && bracketDepth == 0 && braceDepth == 0) {
                    parts.add(input.substring(start, i));
                    start = i + 1;
                }
            }
        }
        parts.add(input.substring(start));
        return parts;
    }

    private static int indexOfTopLevelColon(String entry) {
        boolean inQuotes = false;
        boolean escaped = false;
        for (int i = 0; i < entry.length(); i++) {
            char c = entry.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (c == '\\') {
                escaped = true;
                continue;
            }
            if (c == '"') {
                inQuotes = !inQuotes;
                continue;
            }
            if (!inQuotes && c == ':') {
                return i;
            }
        }
        return -1;
    }

    private static String unescapeJsonString(String quoted) {
        Matcher matcher = STRING_LITERAL_PATTERN.matcher(quoted.trim());
        if (!matcher.matches()) {
            throw new InvalidTokenException("Invalid JSON string literal");
        }
        String raw = matcher.group(1);
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\\' && i + 1 < raw.length()) {
                char next = raw.charAt(++i);
                switch (next) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i + 4 < raw.length()) {
                            String hex = raw.substring(i + 1, i + 5);
                            sb.append((char) Integer.parseInt(hex, 16));
                            i += 4;
                        } else {
                            throw new InvalidTokenException("Invalid unicode escape in JWT");
                        }
                    }
                    default -> throw new InvalidTokenException("Invalid escape sequence in JWT");
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}