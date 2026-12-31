package com.sp.secureauth.service;

import com.sp.secureauth.dto.AuthResponse;
import com.sp.secureauth.dto.LoginRequest;
import com.sp.secureauth.dto.LoginResponse;
import com.sp.secureauth.dto.RegisterRequest;

public interface AuthService {
    AuthResponse register(RegisterRequest request);
    LoginResponse login(LoginRequest request);
}
