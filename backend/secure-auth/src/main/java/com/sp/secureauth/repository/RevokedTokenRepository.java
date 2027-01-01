package com.sp.secureauth.repository;

import com.sp.secureauth.entity.RevokedToken;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;

public interface RevokedTokenRepository
        extends JpaRepository<RevokedToken, Long> {

    boolean existsByToken(String token);
    int deleteByExpiryDateBefore(Instant expiryDate);
}
