package com.sp.secureauth.service;

import com.sp.secureauth.entity.EmailVerificationToken;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.repository.EmailVerificationTokenRepository;
import com.sp.secureauth.repository.UserRepository;
import com.sp.secureauth.security.TokenHasher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class EmailVerificationServiceTest {

    @Mock EmailVerificationTokenRepository tokenRepository;
    @Mock UserRepository userRepository;

    private final TokenHasher tokenHasher = new TokenHasher();
    private EmailVerificationService service;

    @BeforeEach
    void setUp() {
        service = new EmailVerificationService(
                tokenRepository, userRepository, tokenHasher);
    }

    private EmailVerificationToken validToken() {
        User user = new User();
        user.setId(1L);
        user.setEmail("user@example.com");

        EmailVerificationToken token = new EmailVerificationToken();
        token.setId(10L);
        token.setToken(tokenHasher.hash("raw-token"));
        token.setUser(user);
        token.setExpiryDate(LocalDateTime.now().plusMinutes(10));
        return token;
    }

    @Test
    void generateToken_storesHashAndExposesPlainToken() {
        User user = new User();
        when(tokenRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        EmailVerificationToken result = service.generateToken(user);

        assertNotNull(result.getPlainToken());
        assertEquals(tokenHasher.hash(result.getPlainToken()),
                result.getToken());
        assertNotEquals(result.getPlainToken(), result.getToken());
    }

    @Test
    void verifyEmail_success_enablesUserAndConsumesToken() {
        EmailVerificationToken token = validToken();
        User user = token.getUser();

        when(tokenRepository.findByToken(tokenHasher.hash("raw-token")))
                .thenReturn(Optional.of(token));
        when(tokenRepository.deleteByIdAtomic(10L)).thenReturn(1);

        service.verifyEmail("raw-token");

        assertTrue(user.isEnabled());
        verify(userRepository).save(user);
    }

    @Test
    void verifyEmail_tokenReuse_rejected() {
        EmailVerificationToken token = validToken();

        when(tokenRepository.findByToken(any()))
                .thenReturn(Optional.of(token));
        // token already consumed by a concurrent request
        when(tokenRepository.deleteByIdAtomic(10L)).thenReturn(0);

        assertThrows(IllegalArgumentException.class,
                () -> service.verifyEmail("raw-token"));

        verify(userRepository, never()).save(any());
    }

    @Test
    void verifyEmail_expired_rejected() {
        EmailVerificationToken token = validToken();
        token.setExpiryDate(LocalDateTime.now().minusMinutes(1));

        when(tokenRepository.findByToken(any()))
                .thenReturn(Optional.of(token));

        assertThrows(IllegalArgumentException.class,
                () -> service.verifyEmail("raw-token"));

        verify(tokenRepository, never()).deleteByIdAtomic(anyLong());
        verify(userRepository, never()).save(any());
    }

    @Test
    void verifyEmail_unknownToken_rejected() {
        when(tokenRepository.findByToken(any())).thenReturn(Optional.empty());

        assertThrows(IllegalArgumentException.class,
                () -> service.verifyEmail("bad"));
    }
}
