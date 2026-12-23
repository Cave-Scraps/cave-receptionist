package com.cavescraps.bastion.auth.api;

import com.cavescraps.bastion.auth.api.dto.AuthResponse;
import com.cavescraps.bastion.auth.api.dto.LoginCommand;
import com.cavescraps.bastion.auth.api.dto.LogoutCommand;
import com.cavescraps.bastion.auth.api.dto.OtpRequestCommand;
import com.cavescraps.bastion.auth.api.dto.OtpVerifyCommand;
import com.cavescraps.bastion.auth.api.dto.RegisterCommand;
import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.token.api.dto.RefreshTokenCommand;

public interface AuthFacade {

    /**
     * Authenticates a principal within a tenant and issues a fresh access/refresh token pair.
     */
    AuthResponse login(LoginCommand command);

    /**
     * Authenticates a principal without issuing tokens.
     */
    UserPrincipalDto authenticate(LoginCommand command);

    void requestOtp(OtpRequestCommand command);

    AuthResponse loginWithOtp(OtpVerifyCommand command);

    /**
     * Registers a new account in the target tenant and issues an initial access/refresh token pair.
     */
    AuthResponse register(RegisterCommand command);

    /**
     * Rotates a valid refresh token within its tenant and app and returns an updated token pair.
     */
    AuthResponse refresh(RefreshTokenCommand command);

    /**
     * Revokes the supplied refresh token within the target tenant and app.
     */
    boolean logout(LogoutCommand command);
}