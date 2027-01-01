package com.sp.secureauth.service;

import com.sp.secureauth.repository.RefreshTokenRepository;
import com.sp.secureauth.repository.RevokedTokenRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class TokenCleanupService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final RevokedTokenRepository revokedTokenRepository;

    @Scheduled(cron = "0 0 2 * * *", zone = "Asia/Kolkata")
    @Transactional
    public void cleanupExpiredTokens() {

        Instant nowInstant = Instant.now();
        LocalDateTime nowLocal = LocalDateTime.now();

        int deletedRefreshTokens =
                refreshTokenRepository.deleteByExpiryDateBefore(nowLocal);

        int deletedRevokedTokens =
                revokedTokenRepository.deleteByExpiryDateBefore(nowInstant);

        System.out.println(
                "Expired Refresh Tokens deleted: " + deletedRefreshTokens
        );

        System.out.println(
                "Expired Revoked Tokens deleted: " + deletedRevokedTokens
        );
    }
}
