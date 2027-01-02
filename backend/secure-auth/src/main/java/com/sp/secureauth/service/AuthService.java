package com.sp.secureauth.service;

import com.sp.secureauth.dto.request.*;
import com.sp.secureauth.dto.response.AuthResponse;
import com.sp.secureauth.dto.response.LoginResponse;
import com.sp.secureauth.dto.response.RefreshTokenResponse;

public interface AuthService {
    AuthResponse register(RegisterRequest request);
    LoginResponse login(LoginRequest request);
    LoginResponse oauth2Login(String email);
    RefreshTokenResponse refreshToken(RefreshTokenRequest request);
    void logout(RefreshTokenRequest request, String accessToken);
    void resendVerificationEmail(ResendVerificationRequest request);
    void forgotPassword(ForgotPasswordRequest request);
    void validateResetToken(String token);

    void resetPassword(ResetPasswordRequest request);
}
