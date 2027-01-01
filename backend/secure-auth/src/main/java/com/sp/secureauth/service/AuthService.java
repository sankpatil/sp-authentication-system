package com.sp.secureauth.service;

import com.sp.secureauth.dto.*;

public interface AuthService {
    AuthResponse register(RegisterRequest request);
    LoginResponse login(LoginRequest request);
    RefreshTokenResponse refreshToken(RefreshTokenRequest request);
    void logout(RefreshTokenRequest request, String accessToken);
    void resendVerificationEmail(ResendVerificationRequest request);
}
