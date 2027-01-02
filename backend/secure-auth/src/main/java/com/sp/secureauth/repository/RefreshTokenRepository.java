package com.sp.secureauth.repository;

import com.sp.secureauth.entity.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    Optional<RefreshToken> findByToken(String token);
    void deleteAllByUserId(Long userId);
    Optional<RefreshToken> findByTokenAndRevokedFalse(String token);
    int deleteByExpiryDateBefore(LocalDateTime expiryDate);
    int deleteByRevokedTrue();
    List<RefreshToken> findAllByUserIdAndRevokedFalse(Long userId);

    /**
     * Atomically revokes an active refresh token.
     * Returns 1 if this call revoked it, 0 if it was already
     * revoked/consumed - prevents refresh-token replay races.
     */
    @Modifying(clearAutomatically = true)
    @Query("UPDATE RefreshToken r SET r.revoked = true "
            + "WHERE r.id = :id AND r.revoked = false")
    int revokeIfActive(@Param("id") Long id);
}
