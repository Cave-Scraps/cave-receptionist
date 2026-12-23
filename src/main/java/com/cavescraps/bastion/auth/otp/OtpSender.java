package com.cavescraps.bastion.auth.otp;

public interface OtpSender {

    void sendOtp(String tenantId, String destination, String otpCode, String purpose);
}