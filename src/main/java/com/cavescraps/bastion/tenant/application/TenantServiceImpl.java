package com.cavescraps.bastion.tenant.application;

import com.cavescraps.bastion.tenant.api.TenantFacade;
import com.cavescraps.bastion.tenant.api.dto.AppClientDto;
import com.cavescraps.bastion.tenant.api.dto.TenantContextDto;
import com.cavescraps.bastion.tenant.domain.exception.TenantNotFoundException;
import com.cavescraps.bastion.tenant.domain.model.TenantAppConfig;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;

@Service
public class TenantServiceImpl implements TenantFacade {

    private final Map<String, TenantAppConfig> configsByKey = new ConcurrentHashMap<>();

    public TenantServiceImpl() {
        registerDefault(new TenantAppConfig(
                "default",
                "freestep",
                true,
                Set.of("PASSWORD", "OTP", "GOOGLE_OAUTH2"),
                List.of("http://localhost:3000", "https://freestep.app"),
                "STANDARD"
        ));
    }

    public TenantServiceImpl(List<TenantAppConfig> initialConfigs) {
        this();
        if (initialConfigs != null) {
            for (TenantAppConfig config : initialConfigs) {
                if (config != null) {
                    register(config);
                }
            }
        }
    }

    public final void register(TenantAppConfig config) {
        Objects.requireNonNull(config, "config must not be null");
        configsByKey.put(compositeKey(config.tenantId(), config.appId()), config);
    }

    private void registerDefault(TenantAppConfig config) {
        configsByKey.putIfAbsent(compositeKey(config.tenantId(), config.appId()), config);
    }

    @Override
    public TenantContextDto resolveContext(String tenantId, String appId) {
        TenantAppConfig config = requireActiveConfig(tenantId, appId);
        return new TenantContextDto(
                config.tenantId(),
                config.appId(),
                config.active(),
                config.allowedAuthMethods(),
                config.allowedOrigins(),
                config.rateLimitTier()
        );
    }

    @Override
    public AppClientDto getAppClient(String tenantId, String appId) {
        TenantAppConfig config = requireActiveConfig(tenantId, appId);
        return new AppClientDto(
                config.appId(),
                config.tenantId(),
                config.appId(),
                config.active(),
                config.allowedAuthMethods()
        );
    }

    @Override
    public boolean isAuthMethodAllowed(String tenantId, String appId, String authMethod) {
        TenantAppConfig config = requireActiveConfig(tenantId, appId);
        return config.supportsAuthMethod(authMethod);
    }

    private TenantAppConfig requireActiveConfig(String tenantId, String appId) {
        String normalizedTenant = normalizeRequired(tenantId, "tenantId");
        String normalizedApp = normalizeRequired(appId, "appId");
        TenantAppConfig config = configsByKey.get(compositeKey(normalizedTenant, normalizedApp));
        if (config == null) {
            throw new TenantNotFoundException(
                    normalizedTenant,
                    normalizedApp,
                    "No tenant configuration found for tenantId=" + normalizedTenant + ", appId=" + normalizedApp
            );
        }
        if (!config.active()) {
            throw new TenantNotFoundException(
                    normalizedTenant,
                    normalizedApp,
                    "Tenant app configuration is inactive for tenantId=" + normalizedTenant + ", appId=" + normalizedApp
            );
        }
        return config;
    }

    private static String compositeKey(String tenantId, String appId) {
        return tenantId.trim() + "::" + appId.trim();
    }

    private static String normalizeRequired(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }
}