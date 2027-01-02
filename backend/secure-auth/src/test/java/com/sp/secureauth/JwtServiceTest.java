package com.sp.secureauth;

import com.sp.secureauth.config.JwtProperties;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.enums.UserRole;
import com.sp.secureauth.security.CustomUserDetails;
import com.sp.secureauth.security.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private JwtService jwtService;
    private JwtProperties jwtProperties;

    private static final String SECRET = Base64.getEncoder()
            .encodeToString(
                    "test-secret-key-that-is-long-enough-for-hs256-0123456789"
                            .getBytes()
            );

    @BeforeEach
    void setUp() {
        jwtProperties = new JwtProperties();
        jwtProperties.setSecret(SECRET);
        jwtProperties.setAccessTokenExpiration(900_000);
        jwtProperties.setRefreshTokenExpiration(604_800_000);
        jwtService = new JwtService(jwtProperties);
    }

    private User testUser(int tokenVersion) {
        User user = new User();
        user.setEmail("user@example.com");
        user.setPassword("encoded");
        user.setRole(UserRole.USER);
        user.setEnabled(true);
        user.setTokenVersion(tokenVersion);
        return user;
    }

    @Test
    void accessToken_containsEmailAndValidates() {
        User user = testUser(0);

        String token = jwtService.generateAccessToken(
                user.getEmail(), user.getTokenVersion());

        assertEquals("user@example.com", jwtService.extractEmail(token));
        assertEquals("access", jwtService.extractTokenType(token));
        assertTrue(jwtService.isTokenValid(token, new CustomUserDetails(user)));
    }

    @Test
    void tokenVersionMismatch_invalidatesToken() {
        User user = testUser(0);

        String token = jwtService.generateAccessToken(
                user.getEmail(), 0);

        // Simulate password change: version bumped to 1
        user.setTokenVersion(1);

        assertFalse(jwtService.isTokenValid(token, new CustomUserDetails(user)));
    }

    @Test
    void refreshToken_rejectedAsAccessToken() {
        User user = testUser(0);

        String refreshToken = jwtService.generateRefreshToken(
                user.getEmail(), 0);

        assertFalse(
                jwtService.isTokenValid(refreshToken, new CustomUserDetails(user))
        );
        assertTrue(
                jwtService.isRefreshTokenValid(
                        refreshToken, new CustomUserDetails(user))
        );
    }

    @Test
    void disabledUser_tokenInvalid() {
        User user = testUser(0);
        user.setEnabled(false);

        String token = jwtService.generateAccessToken(
                user.getEmail(), 0);

        assertFalse(jwtService.isTokenValid(token, new CustomUserDetails(user)));
    }

    @Test
    void nonCustomUserDetails_failsClosed() {
        User user = testUser(0);

        String token = jwtService.generateAccessToken(
                user.getEmail(), 0);

        // A plain Spring UserDetails cannot prove tokenVersion -
        // validation must fail closed, not silently pass
        org.springframework.security.core.userdetails.UserDetails
                plainUserDetails =
                org.springframework.security.core.userdetails.User
                        .withUsername(user.getEmail())
                        .password("encoded")
                        .roles("USER")
                        .build();

        assertFalse(jwtService.isTokenValid(token, plainUserDetails));
    }

    @Test
    void expiredToken_throwsJwtException() {
        jwtProperties.setAccessTokenExpiration(-1000);
        JwtService expiredJwtService = new JwtService(jwtProperties);

        User user = testUser(0);
        String token = expiredJwtService.generateAccessToken(
                user.getEmail(), 0);

        // jjwt rejects expired tokens during parsing; callers catch JwtException
        assertThrows(
                io.jsonwebtoken.JwtException.class,
                () -> jwtService.isTokenValid(
                        token, new CustomUserDetails(user))
        );
    }
}
