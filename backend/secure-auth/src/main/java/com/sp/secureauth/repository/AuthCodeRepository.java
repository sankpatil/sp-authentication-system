package com.sp.secureauth.repository;

import com.sp.secureauth.entity.AuthCode;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Optional;

public interface AuthCodeRepository
        extends JpaRepository<AuthCode, Long> {

    Optional<AuthCode> findByCode(String codeHash);

    int deleteByExpiresAtBefore(LocalDateTime expiryDate);

    /**
     * Atomically marks an unused, unexpired auth code as used.
     * Returns 1 if this call consumed the code, 0 otherwise -
     * guarantees single-use even under concurrent exchanges.
     */
    @Modifying(clearAutomatically = true)
    @Query("UPDATE AuthCode a SET a.used = true "
            + "WHERE a.id = :id AND a.used = false "
            + "AND a.expiresAt > :now")
    int consumeIfUnused(
            @Param("id") Long id,
            @Param("now") LocalDateTime now
    );
}
