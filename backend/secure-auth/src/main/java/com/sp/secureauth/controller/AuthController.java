package com.sp.secureauth.controller;

import com.sp.secureauth.dto.response.AuthResponse;
import com.sp.secureauth.dto.request.ForgotPasswordRequest;
import com.sp.secureauth.dto.request.LoginRequest;
import com.sp.secureauth.dto.request.OAuth2ExchangeRequest;
import com.sp.secureauth.dto.request.ResetPasswordRequest;
import com.sp.secureauth.dto.response.LoginResponse;
import com.sp.secureauth.dto.response.RefreshTokenResponse;
import com.sp.secureauth.dto.response.UserProfileResponse;
import com.sp.secureauth.dto.request.RefreshTokenRequest;
import com.sp.secureauth.dto.request.RegisterRequest;
import com.sp.secureauth.dto.request.ResendVerificationRequest;
import com.sp.secureauth.service.AuthCodeService;
import com.sp.secureauth.service.AuthService;
import com.sp.secureauth.service.EmailVerificationService;
import com.sp.secureauth.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final EmailVerificationService emailVerificationService;
    private final AuthCodeService authCodeService;
    private final UserService userService;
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
    @PostMapping("/forgot-password")
    public ResponseEntity<String> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request) {

        authService.forgotPassword(request);

        return ResponseEntity.ok(
                "If the email is registered, a password reset link will be sent."
        );
    }
    @GetMapping("/reset-password")
    public ResponseEntity<String> validateResetToken(
            @RequestParam String token) {

        authService.validateResetToken(token);

        return ResponseEntity.ok(
                "Password reset token is valid. You can now reset your password."
        );
    }
    @PostMapping("/reset-password")
    public ResponseEntity<String> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request) {

        authService.resetPassword(request);

        return ResponseEntity.ok("Password reset successful");
    }
    @PostMapping("/oauth2/exchange")
    public ResponseEntity<LoginResponse> exchangeOAuth2Code(
            @Valid @RequestBody OAuth2ExchangeRequest request) {

        return ResponseEntity.ok(
                authCodeService.exchangeAuthCode(request.code())
        );
    }
    @GetMapping("/me")
    public UserProfileResponse getCurrentUser(
            @AuthenticationPrincipal UserDetails userDetails) {

        return userService.getCurrentUserProfile(
                userDetails.getUsername()
        );
    }

}
