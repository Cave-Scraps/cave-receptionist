package com.cavescraps.bastion.token.infrastructure.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;

import com.cavescraps.bastion.token.infrastructure.config.TokenProperties;

@Component
public class RsaKeyProvider {

    private static final int RSA_KEY_SIZE = 2048;

    private final String activeKeyId;
    private final RSAPrivateKey privateKey;
    private final RSAPublicKey activePublicKey;
    private final Map<String, RSAPublicKey> publicKeysByKid;

    public RsaKeyProvider(TokenProperties properties, ResourceLoader resourceLoader) {
        Objects.requireNonNull(properties, "properties must not be null");
        Objects.requireNonNull(resourceLoader, "resourceLoader must not be null");

        this.activeKeyId = properties.getActiveKeyId();
        KeyPair keyPair = resolveKeyPair(properties, resourceLoader);
        this.privateKey = (RSAPrivateKey) keyPair.getPrivate();
        this.activePublicKey = (RSAPublicKey) keyPair.getPublic();

        Map<String, RSAPublicKey> keys = new LinkedHashMap<>();
        keys.put(this.activeKeyId, this.activePublicKey);
        this.publicKeysByKid = Collections.unmodifiableMap(keys);
    }

    public String getActiveKeyId() {
        return activeKeyId;
    }

    public RSAPrivateKey getPrivateKey() {
        return privateKey;
    }

    public RSAPublicKey getActivePublicKey() {
        return activePublicKey;
    }

    public Optional<RSAPublicKey> findPublicKey(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(publicKeysByKid.get(keyId.trim()));
    }

    public Map<String, RSAPublicKey> getPublicKeysByKid() {
        return publicKeysByKid;
    }

    private KeyPair resolveKeyPair(TokenProperties properties, ResourceLoader resourceLoader) {
        String privateLocation = properties.getPrivateKeyPemLocation();
        String publicLocation = properties.getPublicKeyPemLocation();

        boolean hasPrivate = privateLocation != null && !privateLocation.isBlank();
        boolean hasPublic = publicLocation != null && !publicLocation.isBlank();

        if (!hasPrivate && !hasPublic) {
            return generateRsaKeyPair();
        }
        if (!hasPrivate || !hasPublic) {
            throw new IllegalStateException(
                    "Both bastion.token.private-key-pem-location and bastion.token.public-key-pem-location must be configured together"
            );
        }

        try {
            String privatePem = readResourceAsString(resourceLoader.getResource(privateLocation));
            String publicPem = readResourceAsString(resourceLoader.getResource(publicLocation));

            RSAPrivateKey parsedPrivate = parsePrivateKey(privatePem);
            RSAPublicKey parsedPublic = parsePublicKey(publicPem);
            return new KeyPair(parsedPublic, parsedPrivate);
        } catch (IOException | GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to load RSA key pair for Bastion token signing", ex);
        }
    }

    private KeyPair generateRsaKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(RSA_KEY_SIZE);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to generate RSA key pair", ex);
        }
    }

    private String readResourceAsString(Resource resource) throws IOException {
        if (!resource.exists()) {
            throw new IOException("Key resource does not exist: " + resource.getDescription());
        }
        try (InputStream in = resource.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private RSAPrivateKey parsePrivateKey(String pem) throws GeneralSecurityException {
        String stripped = pem
                .replaceAll("-----BEGIN [A-Z0-9 ]+-----", "")
                .replaceAll("-----END [A-Z0-9 ]+-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(stripped);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(decoded);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return (RSAPrivateKey) keyFactory.generatePrivate(keySpec);
    }

    private RSAPublicKey parsePublicKey(String pem) throws GeneralSecurityException {
        String stripped = pem
                .replaceAll("-----BEGIN [A-Z0-9 ]+-----", "")
                .replaceAll("-----END [A-Z0-9 ]+-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(stripped);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(decoded);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return (RSAPublicKey) keyFactory.generatePublic(keySpec);
    }
}