package com.cavescraps.bastion.token.api;

import com.cavescraps.bastion.token.api.dto.IssueTokenCommand;
import com.cavescraps.bastion.token.api.dto.RefreshTokenCommand;
import com.cavescraps.bastion.token.api.dto.TokenClaimsDto;
import com.cavescraps.bastion.token.api.dto.TokenPairResponse;

public interface TokenFacade {

    /**
     * Issues a new RS256 access token and a rotatable refresh token for an authenticated principal.
     */
    TokenPairResponse issueTokens(IssueTokenCommand command);

    /**
     * Validates an existing refresh token, rotates it to a new refresh token, and issues a fresh
     * access token pair.
     */
    TokenPairResponse refreshTokens(RefreshTokenCommand command);

    /**
     * Parses, verifies the RS256 signature and standard/custom claims, and checks expiration for an
     * incoming access JWT.
     */
    TokenClaimsDto parseAndValidateAccessToken(String accessToken);

    /**
     * Revokes a refresh token within the given tenant and app so it can no longer mint new access tokens.
     */
    boolean revokeRefreshToken(String tenantId, String appId, String refreshToken);
}