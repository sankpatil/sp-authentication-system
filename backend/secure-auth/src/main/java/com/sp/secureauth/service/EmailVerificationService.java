package com.sp.secureauth.service;

import com.sp.secureauth.entity.EmailVerificationToken;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.repository.EmailVerificationTokenRepository;
import com.sp.secureauth.repository.UserRepository;
import com.sp.secureauth.security.TokenHasher;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;

@Service
@RequiredArgsConstructor
public class EmailVerificationService {

    private final EmailVerificationTokenRepository tokenRepository;
    private final UserRepository userRepository;
    private final TokenHasher tokenHasher;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final long TOKEN_EXPIRY_MINUTES = 15;

    @Transactional
    public EmailVerificationToken generateToken(User user) {

        // Generate cryptographically secure random token
        byte[] randomBytes = new byte[32];
        SECURE_RANDOM.nextBytes(randomBytes);

        String rawToken = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);

        // Create verification token entity
        EmailVerificationToken verificationToken =
                new EmailVerificationToken();

        verificationToken.setPlainToken(rawToken);
        verificationToken.setToken(tokenHasher.hash(rawToken));
        verificationToken.setUser(user);

        verificationToken.setExpiryDate(
                LocalDateTime.now().plusMinutes(TOKEN_EXPIRY_MINUTES)
        );

        return tokenRepository.save(verificationToken);
    }

    /**
     * Looks up a token by its raw value. Only the SHA-256 hash
     * is ever compared against or stored in the database.
     */
    public EmailVerificationToken getVerificationToken(String rawToken) {

        return tokenRepository.findByToken(tokenHasher.hash(rawToken))
                .orElseThrow(() ->
                        new IllegalArgumentException("Invalid verification token"));
    }

    public boolean isTokenExpired(EmailVerificationToken token) {
        return token.getExpiryDate().isBefore(LocalDateTime.now());
    }

    @Transactional
    public void verifyEmail(String rawToken) {

        EmailVerificationToken verificationToken =
                getVerificationToken(rawToken);

        if (isTokenExpired(verificationToken)) {
            throw new IllegalArgumentException("Verification token has expired");
        }

        // Atomically consume the token before mutating the user -
        // guarantees single-use even under concurrent requests
        if (tokenRepository.deleteByIdAtomic(verificationToken.getId()) != 1) {
            throw new IllegalArgumentException("Invalid verification token");
        }

        User user = verificationToken.getUser();

        user.setEnabled(true);

        userRepository.save(user);
    }

    public void deleteExistingToken(Long userId) {
        tokenRepository.deleteByUserId(userId);
        tokenRepository.flush();
    }

}
