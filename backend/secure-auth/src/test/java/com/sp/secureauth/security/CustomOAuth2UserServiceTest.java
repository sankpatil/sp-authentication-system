package com.sp.secureauth.security;

import com.sp.secureauth.entity.User;
import com.sp.secureauth.enums.UserRole;
import com.sp.secureauth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;
import static org.mockito.Mockito.lenient;

@ExtendWith(MockitoExtension.class)
class CustomOAuth2UserServiceTest {

    @Mock UserRepository userRepository;
    @Mock PasswordEncoder passwordEncoder;

    private CustomOAuth2UserService service;

    @BeforeEach
    void setUp() {
        service = new CustomOAuth2UserService(userRepository, passwordEncoder);
    }

    private OidcUser oidcUser(String email, Object emailVerified) {
        OidcUser oidcUser = mock(OidcUser.class);
        when(oidcUser.getAttribute("email")).thenReturn(email);
        when(oidcUser.getAttribute("name")).thenReturn("Test User");
        lenient().when(oidcUser.getClaim("email_verified"))
                .thenReturn(emailVerified);
        return oidcUser;
    }

    @Test
    void unverifiedEmail_rejected() {
        OidcUser oidcUser = oidcUser("user@example.com", false);

        assertThrows(OAuth2AuthenticationException.class,
                () -> service.processOidcUser(oidcUser));

        verify(userRepository, never()).saveAndFlush(any());
    }

    @Test
    void missingEmail_rejected() {
        OidcUser oidcUser = oidcUser(null, true);

        assertThrows(OAuth2AuthenticationException.class,
                () -> service.processOidcUser(oidcUser));
    }

    @Test
    void verifiedEmail_existingUser_noCreation() {
        OidcUser oidcUser = oidcUser("user@example.com", true);
        when(userRepository.existsByEmail("user@example.com"))
                .thenReturn(true);

        OidcUser result = service.processOidcUser(oidcUser);

        assertSame(oidcUser, result);
        verify(userRepository, never()).saveAndFlush(any());
    }

    @Test
    void verifiedEmail_newUser_createdEnabled() {
        OidcUser oidcUser = oidcUser("new@example.com", true);
        when(userRepository.existsByEmail("new@example.com"))
                .thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("encoded");

        service.processOidcUser(oidcUser);

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).saveAndFlush(captor.capture());

        User saved = captor.getValue();
        assertEquals("new@example.com", saved.getEmail());
        assertEquals(UserRole.USER, saved.getRole());
        assertTrue(saved.isEnabled());
        assertEquals("encoded", saved.getPassword());
    }

    @Test
    void concurrentCreation_uniqueViolation_tolerated() {
        OidcUser oidcUser = oidcUser("race@example.com", true);
        // first check: user doesn't exist; second check (after
        // constraint violation): concurrent request created it
        when(userRepository.existsByEmail("race@example.com"))
                .thenReturn(false, true);
        when(passwordEncoder.encode(anyString())).thenReturn("encoded");
        doThrow(new DataIntegrityViolationException("duplicate"))
                .when(userRepository).saveAndFlush(any());

        OidcUser result = service.processOidcUser(oidcUser);

        assertSame(oidcUser, result);
    }

    @Test
    void concurrentCreation_violationWithoutUser_rethrown() {
        OidcUser oidcUser = oidcUser("other@example.com", true);
        when(userRepository.existsByEmail("other@example.com"))
                .thenReturn(false, false);
        when(passwordEncoder.encode(anyString())).thenReturn("encoded");
        doThrow(new DataIntegrityViolationException("other constraint"))
                .when(userRepository).saveAndFlush(any());

        assertThrows(DataIntegrityViolationException.class,
                () -> service.processOidcUser(oidcUser));
    }
}
