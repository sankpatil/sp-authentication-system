package com.sp.secureauth.service.impl;

import com.sp.secureauth.config.JwtProperties;
import com.sp.secureauth.dto.request.LoginRequest;
import com.sp.secureauth.dto.request.RefreshTokenRequest;
import com.sp.secureauth.dto.request.ResetPasswordRequest;
import com.sp.secureauth.dto.response.LoginResponse;
import com.sp.secureauth.entity.PasswordResetToken;
import com.sp.secureauth.entity.RefreshToken;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.mapper.UserMapper;
import com.sp.secureauth.repository.RefreshTokenRepository;
import com.sp.secureauth.repository.RevokedTokenRepository;
import com.sp.secureauth.repository.UserRepository;
import com.sp.secureauth.security.JwtService;
import com.sp.secureauth.service.EmailSendingService;
import com.sp.secureauth.service.EmailVerificationService;
import com.sp.secureauth.service.PasswordResetService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Date;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceImplTest {

    @Mock UserRepository userRepository;
    @Mock PasswordEncoder passwordEncoder;
    @Mock UserMapper userMapper;
    @Mock JwtService jwtService;
    @Mock AuthenticationManager authenticationManager;
    @Mock UserDetailsService userDetailsService;
    @Mock RefreshTokenRepository refreshTokenRepository;
    @Mock RevokedTokenRepository revokedTokenRepository;
    @Mock JwtProperties jwtProperties;
    @Mock EmailVerificationService emailVerificationService;
    @Mock EmailSendingService emailSendingService;
    @Mock PasswordResetService passwordResetService;

    @InjectMocks AuthServiceImpl authService;

    private User user;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(
                authService, "appBaseUrl", "http://test-backend");

        user = new User();
        user.setId(1L);
        user.setEmail("user@example.com");
        user.setEnabled(true);
        user.setTokenVersion(0);
    }

    private RefreshToken activeStoredToken() {
        RefreshToken token = new RefreshToken();
        token.setId(5L);
        token.setToken("raw-refresh");
        token.setUser(user);
        token.setExpiryDate(LocalDateTime.now().plusDays(7));
        return token;
    }

    // ---------- refresh token rotation ----------

    @Test
    void refreshToken_replayRejected_whenRotationLost() {
        RefreshTokenRequest request = new RefreshTokenRequest("raw-refresh");
        UserDetails userDetails = mock(UserDetails.class);
        RefreshToken stored = activeStoredToken();

        when(jwtService.extractEmail("raw-refresh"))
                .thenReturn("user@example.com");
        when(userDetailsService.loadUserByUsername("user@example.com"))
                .thenReturn(userDetails);
        when(jwtService.isRefreshTokenValid("raw-refresh", userDetails))
                .thenReturn(true);
        when(refreshTokenRepository.findByTokenAndRevokedFalse("raw-refresh"))
                .thenReturn(Optional.of(stored));
        // concurrent request already rotated this token
        when(refreshTokenRepository.revokeIfActive(5L)).thenReturn(0);

        assertThrows(BadCredentialsException.class,
                () -> authService.refreshToken(request));
    }

    @Test
    void refreshToken_success_rotatesOnlyPresentedToken() {
        RefreshTokenRequest request = new RefreshTokenRequest("raw-refresh");
        UserDetails userDetails = mock(UserDetails.class);
        RefreshToken stored = activeStoredToken();

        when(jwtService.extractEmail("raw-refresh"))
                .thenReturn("user@example.com");
        when(userDetailsService.loadUserByUsername("user@example.com"))
                .thenReturn(userDetails);
        when(jwtService.isRefreshTokenValid("raw-refresh", userDetails))
                .thenReturn(true);
        when(refreshTokenRepository.findByTokenAndRevokedFalse("raw-refresh"))
                .thenReturn(Optional.of(stored));
        when(refreshTokenRepository.revokeIfActive(5L)).thenReturn(1);
        when(jwtService.generateAccessToken("user@example.com", 0))
                .thenReturn("new-access");
        when(jwtService.generateRefreshToken("user@example.com", 0))
                .thenReturn("new-refresh");
        when(jwtProperties.getRefreshTokenExpiration()).thenReturn(604800000L);

        var response = authService.refreshToken(request);

        assertEquals("new-access", response.accessToken());
        assertEquals("new-refresh", response.refreshToken());

        // only the presented token was revoked; no mass deletion
        verify(refreshTokenRepository).revokeIfActive(5L);
        verify(refreshTokenRepository, never()).deleteAllByUserId(anyLong());
        verify(refreshTokenRepository).save(any(RefreshToken.class));
    }

    // ---------- multiple device login ----------

    @Test
    void login_doesNotInvalidateOtherDeviceSessions() {
        LoginRequest request = new LoginRequest();
        request.setEmail("user@example.com");
        request.setPassword("pass");

        LoginResponse mapped = new LoginResponse();
        mapped.setEmail("user@example.com");

        when(userRepository.findByEmail("user@example.com"))
                .thenReturn(Optional.of(user));
        when(jwtService.generateAccessToken("user@example.com", 0))
                .thenReturn("access-1");
        when(jwtService.generateRefreshToken("user@example.com", 0))
                .thenReturn("refresh-1");
        when(jwtProperties.getRefreshTokenExpiration()).thenReturn(604800000L);
        when(userMapper.toLoginResponse(user)).thenReturn(mapped);

        authService.login(request);

        // new session token saved, other devices untouched
        verify(refreshTokenRepository, never()).deleteAllByUserId(anyLong());
        verify(refreshTokenRepository).save(any(RefreshToken.class));
    }

    // ---------- logout ----------

    @Test
    void logout_invalidAccessToken_noDatabaseMutation() {
        RefreshTokenRequest request = new RefreshTokenRequest("raw-refresh");
        UserDetails userDetails = mock(UserDetails.class);
        RefreshToken stored = activeStoredToken();

        when(jwtService.extractEmail("raw-refresh"))
                .thenReturn("user@example.com");
        when(jwtService.extractTokenType("raw-refresh")).thenReturn("refresh");
        when(refreshTokenRepository.findByTokenAndRevokedFalse("raw-refresh"))
                .thenReturn(Optional.of(stored));

        when(jwtService.extractEmail("bad-access"))
                .thenReturn("user@example.com");
        when(jwtService.extractTokenType("bad-access")).thenReturn("access");
        when(userDetailsService.loadUserByUsername("user@example.com"))
                .thenReturn(userDetails);
        when(jwtService.isTokenValid("bad-access", userDetails))
                .thenReturn(false);

        assertThrows(BadCredentialsException.class,
                () -> authService.logout(request, "bad-access"));

        // nothing was revoked or written
        verify(refreshTokenRepository, never()).revokeIfActive(anyLong());
        verify(refreshTokenRepository, never()).save(any());
        verify(revokedTokenRepository, never()).save(any());
    }

    @Test
    void logout_success_revokesBothTokens() {
        RefreshTokenRequest request = new RefreshTokenRequest("raw-refresh");
        UserDetails userDetails = mock(UserDetails.class);
        RefreshToken stored = activeStoredToken();

        when(jwtService.extractEmail("raw-refresh"))
                .thenReturn("user@example.com");
        when(jwtService.extractTokenType("raw-refresh")).thenReturn("refresh");
        when(refreshTokenRepository.findByTokenAndRevokedFalse("raw-refresh"))
                .thenReturn(Optional.of(stored));

        when(jwtService.extractEmail("good-access"))
                .thenReturn("user@example.com");
        when(jwtService.extractTokenType("good-access")).thenReturn("access");
        when(userDetailsService.loadUserByUsername("user@example.com"))
                .thenReturn(userDetails);
        when(jwtService.isTokenValid("good-access", userDetails))
                .thenReturn(true);
        when(jwtService.extractExpiration("good-access"))
                .thenReturn(new Date(System.currentTimeMillis() + 60000));
        when(refreshTokenRepository.revokeIfActive(5L)).thenReturn(1);

        authService.logout(request, "good-access");

        verify(refreshTokenRepository).revokeIfActive(5L);
        verify(revokedTokenRepository).save(any());
    }

    // ---------- password reset ----------

    @Test
    void resetPassword_tokenReuse_rejected() {
        ResetPasswordRequest request =
                new ResetPasswordRequest("raw-reset", "NewPass123!");

        PasswordResetToken resetToken = new PasswordResetToken();
        resetToken.setId(9L);
        resetToken.setUser(user);
        resetToken.setExpiryDate(LocalDateTime.now().plusMinutes(10));

        when(passwordResetService.getToken("raw-reset"))
                .thenReturn(resetToken);
        when(passwordResetService.isTokenExpired(resetToken))
                .thenReturn(false);
        // token already consumed concurrently
        when(passwordResetService.consumeToken(resetToken))
                .thenReturn(false);

        assertThrows(IllegalArgumentException.class,
                () -> authService.resetPassword(request));
    }

    @Test
    void resetPassword_success_consumesTokenAndRevokesSessions() {
        ResetPasswordRequest request =
                new ResetPasswordRequest("raw-reset", "NewPass123!");

        PasswordResetToken resetToken = new PasswordResetToken();
        resetToken.setId(9L);
        resetToken.setUser(user);
        resetToken.setExpiryDate(LocalDateTime.now().plusMinutes(10));

        when(passwordResetService.getToken("raw-reset"))
                .thenReturn(resetToken);
        when(passwordResetService.isTokenExpired(resetToken))
                .thenReturn(false);
        when(passwordResetService.consumeToken(resetToken))
                .thenReturn(true);

        authService.resetPassword(request);

        assertNotEquals("NewPass123!", user.getPassword());
        verify(userRepository).save(user);
        verify(refreshTokenRepository).deleteAllByUserId(1L);
        assertEquals(1, user.getTokenVersion());
    }
}
