package com.sp.secureauth.service;

import com.sp.secureauth.repository.AuthCodeRepository;
import com.sp.secureauth.repository.EmailVerificationTokenRepository;
import com.sp.secureauth.repository.PasswordResetTokenRepository;
import com.sp.secureauth.repository.RefreshTokenRepository;
import com.sp.secureauth.repository.RevokedTokenRepository;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class TokenCleanupService {

    private static final Logger log =
            LoggerFactory.getLogger(TokenCleanupService.class);

    private final RefreshTokenRepository refreshTokenRepository;
    private final RevokedTokenRepository revokedTokenRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final EmailVerificationTokenRepository emailVerificationTokenRepository;
    private final AuthCodeRepository authCodeRepository;

    @Scheduled(cron = "0 0 2 * * *", zone = "Asia/Kolkata")
    @Transactional
    public void cleanupExpiredTokens() {

        Instant nowInstant = Instant.now();
        LocalDateTime nowLocal = LocalDateTime.now();

        int deletedRefreshTokens =
                refreshTokenRepository.deleteByExpiryDateBefore(nowLocal);

        int deletedRevokedRefreshTokens =
                refreshTokenRepository.deleteByRevokedTrue();

        int deletedRevokedTokens =
                revokedTokenRepository.deleteByExpiryDateBefore(nowInstant);

        int deletedResetTokens =
                passwordResetTokenRepository.deleteByExpiryDateBefore(nowLocal);

        int deletedVerificationTokens =
                emailVerificationTokenRepository.deleteByExpiryDateBefore(nowLocal);

        int deletedAuthCodes =
                authCodeRepository.deleteByExpiresAtBefore(nowLocal);

        log.info(
                "Token cleanup - expired refresh: {}, revoked refresh: {}, "
                        + "revoked access: {}, reset: {}, verification: {}, auth codes: {}",
                deletedRefreshTokens,
                deletedRevokedRefreshTokens,
                deletedRevokedTokens,
                deletedResetTokens,
                deletedVerificationTokens,
                deletedAuthCodes
        );
    }
}
