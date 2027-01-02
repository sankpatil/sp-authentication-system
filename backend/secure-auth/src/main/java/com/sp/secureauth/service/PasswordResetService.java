package com.sp.secureauth.service;

import com.sp.secureauth.entity.PasswordResetToken;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.repository.PasswordResetTokenRepository;
import com.sp.secureauth.security.TokenHasher;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;

@Service
@RequiredArgsConstructor
public class PasswordResetService {

    private final PasswordResetTokenRepository tokenRepository;
    private final TokenHasher tokenHasher;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final long TOKEN_EXPIRY_MINUTES = 15;

    @Transactional
    public PasswordResetToken generateToken(User user) {

        tokenRepository.deleteByUserId(user.getId());
        tokenRepository.flush();

        byte[] randomBytes = new byte[32];
        SECURE_RANDOM.nextBytes(randomBytes);

        String rawToken = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);

        PasswordResetToken resetToken = new PasswordResetToken();
        resetToken.setPlainToken(rawToken);
        resetToken.setToken(tokenHasher.hash(rawToken));
        resetToken.setUser(user);
        resetToken.setExpiryDate(
                LocalDateTime.now().plusMinutes(TOKEN_EXPIRY_MINUTES)
        );

        return tokenRepository.save(resetToken);
    }

    /**
     * Looks up a token by its raw value. Only the SHA-256 hash
     * is ever compared against or stored in the database.
     */
    public PasswordResetToken getToken(String rawToken) {
        return tokenRepository.findByToken(tokenHasher.hash(rawToken))
                .orElseThrow(() ->
                        new IllegalArgumentException("Invalid password reset token"));
    }

    public boolean isTokenExpired(PasswordResetToken token) {
        return token.getExpiryDate().isBefore(LocalDateTime.now());
    }

    /**
     * Atomically consumes the token. Returns false if another
     * request already consumed it (single-use guarantee).
     */
    @Transactional
    public boolean consumeToken(PasswordResetToken token) {
        return tokenRepository.deleteByIdAtomic(token.getId()) == 1;
    }

    @Transactional
    public void deleteToken(PasswordResetToken token) {
        tokenRepository.delete(token);
    }
}
