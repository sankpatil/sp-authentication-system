package com.sp.secureauth.service.impl;

import com.sp.secureauth.config.JwtProperties;
import com.sp.secureauth.dto.request.*;
import com.sp.secureauth.dto.response.AuthResponse;
import com.sp.secureauth.dto.response.LoginResponse;
import com.sp.secureauth.dto.response.RefreshTokenResponse;
import com.sp.secureauth.entity.EmailVerificationToken;
import com.sp.secureauth.entity.PasswordResetToken;
import com.sp.secureauth.entity.RefreshToken;
import com.sp.secureauth.entity.RevokedToken;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.enums.UserRole;
import com.sp.secureauth.mapper.UserMapper;
import com.sp.secureauth.repository.RefreshTokenRepository;
import com.sp.secureauth.repository.RevokedTokenRepository;
import com.sp.secureauth.repository.UserRepository;
import com.sp.secureauth.security.JwtService;
import com.sp.secureauth.service.AuthService;
import com.sp.secureauth.service.EmailSendingService;
import com.sp.secureauth.service.EmailVerificationService;
import com.sp.secureauth.service.PasswordResetService;
import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class AuthServiceImpl implements AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final UserMapper userMapper;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final UserDetailsService userDetailsService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RevokedTokenRepository revokedTokenRepository;
    private final JwtProperties jwtProperties;
    private final EmailVerificationService emailVerificationService;
    private final EmailSendingService emailSendingService;
    private final PasswordResetService passwordResetService;

    @Value("${app.base-url}")
    private String appBaseUrl;

    @Override
    @Transactional
    public AuthResponse register(RegisterRequest request) {

        if (userRepository.existsByEmail(request.getEmail())) {
            throw new IllegalArgumentException("Email already exists");
        }

        User user = userMapper.toEntity(request);
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        user.setRole(UserRole.USER);
        user.setEnabled(false);

        User savedUser = userRepository.save(user);
        EmailVerificationToken verificationToken =
                emailVerificationService.generateToken(savedUser);
        String token = verificationToken.getPlainToken();
        String verificationLink =
                appBaseUrl + "/api/v1/auth/verify-email?token=" + token;
        emailSendingService.sendVerificationEmail(
                savedUser.getEmail(),
                verificationLink
        );
        return userMapper.toAuthResponse(savedUser);
    }

    @Override
    @Transactional
    public LoginResponse login(LoginRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        return buildLoginResponse(user);
    }

    @Override
    @Transactional
    public LoginResponse oauth2Login(String email) {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        if (!user.isEnabled()) {
            throw new DisabledException("Your account is disabled");
        }

        return buildLoginResponse(user);
    }

    private LoginResponse buildLoginResponse(User user) {

        int tokenVersion = user.getTokenVersion() == null
                ? 0
                : user.getTokenVersion();

        String accessToken =
                jwtService.generateAccessToken(user.getEmail(), tokenVersion);

        String refreshToken =
                jwtService.generateRefreshToken(user.getEmail(), tokenVersion);

        saveRefreshToken(refreshToken, user);

        LoginResponse response = userMapper.toLoginResponse(user);

        response.setAccessToken(accessToken);
        response.setRefreshToken(refreshToken);

        return response;
    }

    @Override
    @Transactional
    public RefreshTokenResponse refreshToken(
            RefreshTokenRequest request) {

        String token = request.refreshToken();

        String email;
        UserDetails userDetails;
        try {
            email = jwtService.extractEmail(token);
            userDetails = userDetailsService.loadUserByUsername(email);
        } catch (JwtException e) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        if (!jwtService.isRefreshTokenValid(token, userDetails)) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        RefreshToken storedToken = refreshTokenRepository
                .findByTokenAndRevokedFalse(token)
                .orElseThrow(() ->
                        new BadCredentialsException("Invalid refresh token")
                );

        if (storedToken.getExpiryDate().isBefore(LocalDateTime.now())) {
            throw new BadCredentialsException("Refresh token expired");
        }

        User tokenOwner = storedToken.getUser();

        int tokenVersion = tokenOwner.getTokenVersion() == null
                ? 0
                : tokenOwner.getTokenVersion();

        String newAccessToken =
                jwtService.generateAccessToken(email, tokenVersion);
        String newRefreshToken =
                jwtService.generateRefreshToken(email, tokenVersion);

        // Atomic rotation: only one concurrent request can revoke
        // this token; a replayed token loses the race and is rejected
        if (refreshTokenRepository.revokeIfActive(storedToken.getId()) != 1) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        saveRefreshToken(newRefreshToken, tokenOwner);

        return new RefreshTokenResponse(
                newAccessToken,
                newRefreshToken,
                "Bearer"
        );
    }

    private void saveRefreshToken(String token, User user) {
        // Per-session strategy: a new login creates an additional
        // refresh token without invalidating tokens on other devices.
        // Rotation revokes only the presented token; password
        // change/reset revokes all of the user's tokens.
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setToken(token);
        refreshToken.setUser(user);
        refreshToken.setExpiryDate(LocalDateTime.now()
                .plus(Duration.ofMillis(jwtProperties.getRefreshTokenExpiration())));
        refreshTokenRepository.save(refreshToken);
    }

    @Override
    @Transactional
    public void logout(RefreshTokenRequest request, String accessToken) {

        String token = request.refreshToken();

        String email;
        String tokenType;
        try {
            email = jwtService.extractEmail(token);
            tokenType = jwtService.extractTokenType(token);
        } catch (JwtException e) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        if (!"refresh".equals(tokenType)) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        RefreshToken storedToken = refreshTokenRepository
                .findByTokenAndRevokedFalse(token)
                .orElseThrow(() ->
                        new BadCredentialsException("Invalid refresh token")
                );

        if (storedToken.getExpiryDate().isBefore(LocalDateTime.now())) {
            throw new BadCredentialsException("Refresh token expired");
        }

        if (!storedToken.getUser().getEmail().equals(email)) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        // ---- validate access token before any DB mutation ----
        String accessEmail;
        String accessTokenType;
        try {
            accessEmail = jwtService.extractEmail(accessToken);
            accessTokenType = jwtService.extractTokenType(accessToken);
        } catch (JwtException e) {
            throw new BadCredentialsException("Invalid access token");
        }

        if (!accessEmail.equals(email)
                || !"access".equals(accessTokenType)) {
            throw new BadCredentialsException("Invalid access token");
        }

        UserDetails userDetails =
                userDetailsService.loadUserByUsername(email);

        if (!jwtService.isTokenValid(accessToken, userDetails)) {
            throw new BadCredentialsException("Invalid access token");
        }

        // ---- all validations passed; now mutate state ----
        if (refreshTokenRepository.revokeIfActive(storedToken.getId()) != 1) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        revokeAccessToken(accessToken);
    }

    @Override
    @Transactional
    public void resendVerificationEmail(ResendVerificationRequest request) {

        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        if (user.isEnabled()) {
            throw new IllegalArgumentException("Email is already verified");
        }

        emailVerificationService.deleteExistingToken(user.getId());

        EmailVerificationToken verificationToken =
                emailVerificationService.generateToken(user);

        String token = verificationToken.getPlainToken();

        String verificationLink =
                appBaseUrl + "/api/v1/auth/verify-email?token=" + token;

        emailSendingService.sendVerificationEmail(
                user.getEmail(),
                verificationLink
        );
    }

    @Override
    @Transactional
    public void forgotPassword(ForgotPasswordRequest request) {

        userRepository.findByEmail(request.email())
                .ifPresent(user -> {

                    PasswordResetToken resetToken =
                            passwordResetService.generateToken(user);

                    String token = resetToken.getPlainToken();

                    String resetLink =
                            appBaseUrl + "/api/v1/auth/reset-password?token="
                                    + token;

                    emailSendingService.sendPasswordResetEmail(
                            user.getEmail(),
                            resetLink
                    );
                });
    }

    @Override
    public void validateResetToken(String token) {

        PasswordResetToken resetToken =
                passwordResetService.getToken(token);

        if (passwordResetService.isTokenExpired(resetToken)) {
            throw new IllegalArgumentException(
                    "Password reset token has expired"
            );
        }
    }

    @Override
    @Transactional
    public void resetPassword(ResetPasswordRequest request) {

        PasswordResetToken resetToken =
                passwordResetService.getToken(request.token());

        if (passwordResetService.isTokenExpired(resetToken)) {
            throw new IllegalArgumentException(
                    "Password reset token has expired"
            );
        }

        User user = resetToken.getUser();

        user.setPassword(
                passwordEncoder.encode(request.newPassword())
        );

        user.setTokenVersion(
                (user.getTokenVersion() == null ? 0 : user.getTokenVersion()) + 1
        );

        userRepository.save(user);

        refreshTokenRepository.deleteAllByUserId(user.getId());

        // Atomically consume the token - a concurrent request that
        // already consumed it causes this transaction to roll back
        if (!passwordResetService.consumeToken(resetToken)) {
            throw new IllegalArgumentException(
                    "Invalid password reset token"
            );
        }
    }

    private void revokeAccessToken(String token) {
        RevokedToken revokedToken = new RevokedToken();
        revokedToken.setToken(token);
        revokedToken.setExpiryDate(jwtService.extractExpiration(token).toInstant());
        revokedTokenRepository.save(revokedToken);
    }
}
