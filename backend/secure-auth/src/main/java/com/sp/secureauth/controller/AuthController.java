package com.sp.secureauth.controller;

import com.sp.secureauth.dto.AuthResponse;
import com.sp.secureauth.dto.LoginRequest;
import com.sp.secureauth.dto.LoginResponse;
import com.sp.secureauth.dto.RefreshTokenRequest;
import com.sp.secureauth.dto.RefreshTokenResponse;
import com.sp.secureauth.dto.RegisterRequest;
import com.sp.secureauth.dto.ResendVerificationRequest;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.repository.UserRepository;
import com.sp.secureauth.service.AuthService;
import com.sp.secureauth.service.EmailVerificationService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final EmailVerificationService emailVerificationService;
    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest registerRequest) {
        AuthResponse authResponse = authService.register(registerRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(authResponse);
    }
    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(
            @Valid @RequestBody LoginRequest request) {

        return ResponseEntity.ok(authService.login(request));
    }
    @PostMapping("/refresh")
    public ResponseEntity<RefreshTokenResponse> refreshToken(
            @Valid @RequestBody RefreshTokenRequest request) {

        return ResponseEntity.ok(authService.refreshToken(request));
    }
    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @RequestHeader("Authorization") String authorization,
            @Valid @RequestBody RefreshTokenRequest request) {

        if (!authorization.startsWith("Bearer ")) {
            throw new BadCredentialsException("Invalid authorization header");
        }

        String accessToken = authorization.substring(7);

        authService.logout(request, accessToken);

        return ResponseEntity.noContent().build();
    }
    @GetMapping("/verify-email")
    public ResponseEntity<String> verifyEmail(
            @RequestParam String token) {

        emailVerificationService.verifyEmail(token);

        return ResponseEntity.ok("Email verified successfully");
    }
    @PostMapping("/resend-verification")
    public ResponseEntity<String> resendVerificationEmail(
            @Valid @RequestBody ResendVerificationRequest request) {

        authService.resendVerificationEmail(request);

        return ResponseEntity.ok(
                "Verification email sent successfully"
        );
    }
    @GetMapping("/me")
    public ResponseEntity<?> getCurrentUser(Authentication authentication) {

        return ResponseEntity.ok(
                Map.of(
                        "email", authentication.getName(),
                        "message", "Authenticated user retrieved successfully"
                )
        );
    }

}
