package com.sp.secureauth.service;

import com.sp.secureauth.entity.EmailVerificationToken;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.repository.EmailVerificationTokenRepository;
import com.sp.secureauth.repository.UserRepository;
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

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final long TOKEN_EXPIRY_MINUTES = 15;

    @Transactional
    public EmailVerificationToken generateToken(User user) {

        // Generate cryptographically secure random token
        byte[] randomBytes = new byte[32];
        SECURE_RANDOM.nextBytes(randomBytes);

        String token = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);

        // Create verification token entity
        EmailVerificationToken verificationToken =
                new EmailVerificationToken();

        verificationToken.setToken(token);
        verificationToken.setUser(user);

        verificationToken.setExpiryDate(
                LocalDateTime.now().plusMinutes(TOKEN_EXPIRY_MINUTES)
        );

        return tokenRepository.save(verificationToken);
    }
    public EmailVerificationToken getVerificationToken(String token) {

        return tokenRepository.findByToken(token)
                .orElseThrow(() ->
                        new RuntimeException("Invalid verification token"));
    }
    public boolean isTokenExpired(EmailVerificationToken token) {
        return token.getExpiryDate().isBefore(LocalDateTime.now());
    }
    public void verifyEmail(String token) {

        EmailVerificationToken verificationToken =
                getVerificationToken(token);

        if (isTokenExpired(verificationToken)) {
            throw new RuntimeException("Verification token has expired");
        }
        User user = verificationToken.getUser();

        user.setEnabled(true);

        userRepository.save(user);
        tokenRepository.delete(verificationToken);
    }

    public void deleteExistingToken(Long userId) {
        tokenRepository.deleteByUserId(userId);
        tokenRepository.flush();
    }

}
