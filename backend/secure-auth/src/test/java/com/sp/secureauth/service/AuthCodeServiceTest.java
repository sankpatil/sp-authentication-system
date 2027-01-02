package com.sp.secureauth.service;

import com.sp.secureauth.dto.response.LoginResponse;
import com.sp.secureauth.entity.AuthCode;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.mapper.UserMapper;
import com.sp.secureauth.repository.AuthCodeRepository;
import com.sp.secureauth.repository.UserRepository;
import com.sp.secureauth.security.TokenCipher;
import com.sp.secureauth.security.TokenHasher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;

import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthCodeServiceTest {

    @Mock AuthCodeRepository authCodeRepository;
    @Mock UserRepository userRepository;
    @Mock UserMapper userMapper;

    private final TokenHasher tokenHasher = new TokenHasher();
    private final TokenCipher tokenCipher = new TokenCipher(
            Base64.getEncoder().encodeToString(
                    "0123456789abcdef0123456789abcdef".getBytes()));

    @InjectMocks AuthCodeService authCodeService;

    @BeforeEach
    void setUp() {
        // @InjectMocks cannot inject manually-built collaborators,
        // so construct the service explicitly
        authCodeService = new AuthCodeService(
                authCodeRepository, userRepository, userMapper,
                tokenHasher, tokenCipher);
    }

    private LoginResponse loginResponse() {
        LoginResponse response = new LoginResponse();
        response.setMessage("Login successful");
        response.setEmail("user@example.com");
        response.setFullName("Test User");
        response.setRole("USER");
        response.setAccessToken("raw-access-token");
        response.setRefreshToken("raw-refresh-token");
        return response;
    }

    private AuthCode storedAuthCode() {
        AuthCode authCode = new AuthCode();
        authCode.setId(1L);
        authCode.setCode(tokenHasher.hash("raw-code"));
        authCode.setEmail("user@example.com");
        authCode.setAccessToken(tokenCipher.encrypt("raw-access-token"));
        authCode.setRefreshToken(tokenCipher.encrypt("raw-refresh-token"));
        authCode.setExpiresAt(LocalDateTime.now().plusMinutes(5));
        return authCode;
    }

    @Test
    void createAuthCode_storesHashAndEncryptedTokens() {
        when(authCodeRepository.save(any(AuthCode.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        String rawCode = authCodeService.createAuthCode(loginResponse());

        assertNotNull(rawCode);

        ArgumentCaptor<AuthCode> captor =
                ArgumentCaptor.forClass(AuthCode.class);
        verify(authCodeRepository).save(captor.capture());

        AuthCode saved = captor.getValue();

        // code stored as hash, never plaintext
        assertEquals(tokenHasher.hash(rawCode), saved.getCode());
        assertNotEquals(rawCode, saved.getCode());

        // tokens stored encrypted, never plaintext
        assertNotEquals("raw-access-token", saved.getAccessToken());
        assertNotEquals("raw-refresh-token", saved.getRefreshToken());
        assertEquals("raw-access-token",
                tokenCipher.decrypt(saved.getAccessToken()));
        assertEquals("raw-refresh-token",
                tokenCipher.decrypt(saved.getRefreshToken()));
    }

    @Test
    void exchangeAuthCode_success_returnsTokensAndClearsStorage() {
        AuthCode authCode = storedAuthCode();
        User user = new User();
        user.setEmail("user@example.com");

        when(authCodeRepository.findByCode(tokenHasher.hash("raw-code")))
                .thenReturn(Optional.of(authCode));
        when(authCodeRepository.consumeIfUnused(anyLong(), any()))
                .thenReturn(1);
        when(userRepository.findByEmail("user@example.com"))
                .thenReturn(Optional.of(user));

        LoginResponse mapped = new LoginResponse();
        mapped.setEmail("user@example.com");
        when(userMapper.toLoginResponse(user)).thenReturn(mapped);

        LoginResponse result = authCodeService.exchangeAuthCode("raw-code");

        assertEquals("raw-access-token", result.getAccessToken());
        assertEquals("raw-refresh-token", result.getRefreshToken());

        // stored tokens wiped after exchange
        assertNull(authCode.getAccessToken());
        assertNull(authCode.getRefreshToken());
        verify(authCodeRepository).save(authCode);
    }

    @Test
    void exchangeAuthCode_replayRejected() {
        AuthCode authCode = storedAuthCode();
        authCode.setUsed(true);

        when(authCodeRepository.findByCode(any()))
                .thenReturn(Optional.of(authCode));

        assertThrows(BadCredentialsException.class,
                () -> authCodeService.exchangeAuthCode("raw-code"));

        verify(authCodeRepository, never()).consumeIfUnused(anyLong(), any());
    }

    @Test
    void exchangeAuthCode_expiredRejected() {
        AuthCode authCode = storedAuthCode();
        authCode.setExpiresAt(LocalDateTime.now().minusMinutes(1));

        when(authCodeRepository.findByCode(any()))
                .thenReturn(Optional.of(authCode));

        assertThrows(BadCredentialsException.class,
                () -> authCodeService.exchangeAuthCode("raw-code"));
    }

    @Test
    void exchangeAuthCode_concurrentConsumeLost_throws() {
        AuthCode authCode = storedAuthCode();

        when(authCodeRepository.findByCode(any()))
                .thenReturn(Optional.of(authCode));
        // Another request won the atomic consume race
        when(authCodeRepository.consumeIfUnused(anyLong(), any()))
                .thenReturn(0);

        assertThrows(BadCredentialsException.class,
                () -> authCodeService.exchangeAuthCode("raw-code"));
    }

    @Test
    void exchangeAuthCode_unknownCode_throws() {
        when(authCodeRepository.findByCode(any()))
                .thenReturn(Optional.empty());

        assertThrows(BadCredentialsException.class,
                () -> authCodeService.exchangeAuthCode("nope"));
    }
}
