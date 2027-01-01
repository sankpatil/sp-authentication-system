package com.sp.secureauth.service.impl;

import com.sp.secureauth.config.JwtProperties;
import com.sp.secureauth.dto.*;
import com.sp.secureauth.entity.EmailVerificationToken;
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
import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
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
        String token = verificationToken.getToken();
        String verificationLink =
                "http://localhost:8080/api/v1/auth/verify-email?token=" + token;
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

        String accessToken =
                jwtService.generateAccessToken(user.getEmail());

        String refreshToken =
                jwtService.generateRefreshToken(user.getEmail());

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

        String newAccessToken = jwtService.generateAccessToken(email);
        String newRefreshToken = jwtService.generateRefreshToken(email);

        storedToken.setRevoked(true);
        refreshTokenRepository.save(storedToken);

        saveRefreshToken(newRefreshToken, storedToken.getUser());

        return new RefreshTokenResponse(
                newAccessToken,
                newRefreshToken,
                "Bearer"
        );
    }

    private void saveRefreshToken(String token, User user) {
        refreshTokenRepository.deleteAllByUserId(user.getId());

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

        storedToken.setRevoked(true);
        refreshTokenRepository.save(storedToken);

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

        String token = verificationToken.getToken();

        String verificationLink =
                "http://localhost:8080/api/v1/auth/verify-email?token=" + token;

        emailSendingService.sendVerificationEmail(
                user.getEmail(),
                verificationLink
        );
    }

    private void revokeAccessToken(String token) {
        RevokedToken revokedToken = new RevokedToken();
        revokedToken.setToken(token);
        revokedToken.setExpiryDate(jwtService.extractExpiration(token).toInstant());
        revokedTokenRepository.save(revokedToken);
    }
}
