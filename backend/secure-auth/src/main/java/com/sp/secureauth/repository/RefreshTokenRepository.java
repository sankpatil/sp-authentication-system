package com.sp.secureauth.repository;

import com.sp.secureauth.entity.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    Optional<RefreshToken> findByToken(String token);
    void deleteAllByUserId(Long userId);
    Optional<RefreshToken> findByTokenAndRevokedFalse(String token);
    int deleteByExpiryDateBefore(LocalDateTime expiryDate);
    List<RefreshToken> findAllByUserIdAndRevokedFalse(Long userId);
}
