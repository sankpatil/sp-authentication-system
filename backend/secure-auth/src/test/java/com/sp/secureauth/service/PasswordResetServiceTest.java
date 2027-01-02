package com.sp.secureauth.service;

import com.sp.secureauth.entity.PasswordResetToken;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.repository.PasswordResetTokenRepository;
import com.sp.secureauth.security.TokenHasher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {

    @Mock PasswordResetTokenRepository tokenRepository;

    private final TokenHasher tokenHasher = new TokenHasher();
    private PasswordResetService service;

    @BeforeEach
    void setUp() {
        service = new PasswordResetService(tokenRepository, tokenHasher);
    }

    @Test
    void generateToken_storesHashAndExposesPlainToken() {
        User user = new User();
        user.setId(1L);

        when(tokenRepository.save(any(PasswordResetToken.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        PasswordResetToken result = service.generateToken(user);

        // raw token exposed in-memory for the email link
        assertNotNull(result.getPlainToken());

        // persisted token column contains only the hash
        assertEquals(tokenHasher.hash(result.getPlainToken()),
                result.getToken());
        assertNotEquals(result.getPlainToken(), result.getToken());
        assertEquals(64, result.getToken().length()); // SHA-256 hex
    }

    @Test
    void generateToken_deletesPreviousTokensForUser() {
        User user = new User();
        user.setId(7L);
        when(tokenRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        service.generateToken(user);

        verify(tokenRepository).deleteByUserId(7L);
    }

    @Test
    void getToken_looksUpByHash() {
        PasswordResetToken stored = new PasswordResetToken();
        stored.setToken(tokenHasher.hash("raw-token"));

        when(tokenRepository.findByToken(tokenHasher.hash("raw-token")))
                .thenReturn(Optional.of(stored));

        PasswordResetToken found = service.getToken("raw-token");

        assertSame(stored, found);
        verify(tokenRepository).findByToken(tokenHasher.hash("raw-token"));
    }

    @Test
    void getToken_unknown_throws() {
        when(tokenRepository.findByToken(any())).thenReturn(Optional.empty());

        assertThrows(IllegalArgumentException.class,
                () -> service.getToken("bad"));
    }

    @Test
    void isTokenExpired_checksExpiry() {
        PasswordResetToken token = new PasswordResetToken();
        token.setExpiryDate(LocalDateTime.now().minusMinutes(1));
        assertTrue(service.isTokenExpired(token));

        token.setExpiryDate(LocalDateTime.now().plusMinutes(5));
        assertFalse(service.isTokenExpired(token));
    }

    @Test
    void consumeToken_returnsTrueWhenDeleted() {
        PasswordResetToken token = new PasswordResetToken();
        token.setId(3L);
        when(tokenRepository.deleteByIdAtomic(3L)).thenReturn(1);

        assertTrue(service.consumeToken(token));
    }

    @Test
    void consumeToken_returnsFalseWhenAlreadyConsumed() {
        PasswordResetToken token = new PasswordResetToken();
        token.setId(3L);
        when(tokenRepository.deleteByIdAtomic(3L)).thenReturn(0);

        assertFalse(service.consumeToken(token));
    }
}
