package com.sp.secureauth.repository;

import com.sp.secureauth.entity.EmailVerificationToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Optional;

public interface EmailVerificationTokenRepository
        extends JpaRepository<EmailVerificationToken, Long> {

    Optional<EmailVerificationToken> findByToken(String token);

    void deleteByUserId(Long userId);

    int deleteByExpiryDateBefore(LocalDateTime expiryDate);

    /**
     * Atomically deletes a token row. Returns 1 if this call
     * deleted it, 0 if it was already consumed - enforces
     * single-use under concurrent requests.
     */
    @Modifying
    @Query("DELETE FROM EmailVerificationToken t WHERE t.id = :id")
    int deleteByIdAtomic(@Param("id") Long id);
}
