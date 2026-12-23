package com.cavescraps.bastion.auth.oauth2;

public record OAuthClientDetails(
        String clientId,
        String redirectUri,
        String tenantId,
        String appId
) {
}
