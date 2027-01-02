package com.sp.secureauth.security;

import com.sp.secureauth.config.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.function.Function;

@Service
@RequiredArgsConstructor
public class JwtService {
    private final JwtProperties jwtProperties;

    private SecretKey getSigningKey() {

        byte[] keyBytes = io.jsonwebtoken.io.Decoders.BASE64
                .decode(jwtProperties.getSecret());

        return Keys.hmacShaKeyFor(keyBytes);
    }
    public String generateAccessToken(String email, int tokenVersion) {

        Date issuedAt = new Date();
        Date expiration = new Date(
                issuedAt.getTime() + jwtProperties.getAccessTokenExpiration()
        );

        return Jwts.builder()
                .subject(email)
                .claim("token_type", "access")
                .claim("tv", tokenVersion)
                .issuedAt(issuedAt)
                .expiration(expiration)
                .signWith(getSigningKey())
                .compact();
    }
    public String generateRefreshToken(String email, int tokenVersion) {

        Date issuedAt = new Date();

        Date expiration = new Date(
                issuedAt.getTime() + jwtProperties.getRefreshTokenExpiration()
        );

        return Jwts.builder()
                .subject(email)
                .claim("token_type", "refresh")
                .claim("tv", tokenVersion)
                .issuedAt(issuedAt)
                .expiration(expiration)
                .signWith(getSigningKey())
                .compact();
    }
    public String extractTokenType(String token) {
        return extractClaim(token,
                claims -> claims.get("token_type", String.class));
    }

    private Claims extractAllClaims(String token) {

        return Jwts.parser()
                .verifyWith(getSigningKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public <T> T extractClaim(
            String token,
            Function<Claims, T> claimsResolver) {

        final Claims claims = extractAllClaims(token);

        return claimsResolver.apply(claims);
    }

    public String extractEmail(String token) {

        return extractClaim(token, Claims::getSubject);
    }
    public boolean isTokenValid(String token, UserDetails userDetails) {

        final String email = extractEmail(token);

        return email.equals(userDetails.getUsername())
                && "access".equals(extractTokenType(token))
                && isTokenVersionValid(token, userDetails)
                && !isTokenExpired(token)
                && userDetails.isEnabled();
    }

    private boolean isTokenVersionValid(
            String token,
            UserDetails userDetails) {

        // Fail closed: only CustomUserDetails carries the token
        // version. Any other UserDetails implementation cannot
        // prove the token version, so the token is rejected.
        if (!(userDetails instanceof CustomUserDetails customUserDetails)) {
            return false;
        }

        Integer tokenVersion = extractClaim(
                token,
                claims -> claims.get("tv", Integer.class)
        );

        return java.util.Objects.equals(
                tokenVersion,
                customUserDetails.getTokenVersion()
        );
    }
    private boolean isTokenExpired(String token) {

        return extractExpiration(token).before(new Date());
    }
    public Date extractExpiration(String token) {

        return extractClaim(token, Claims::getExpiration);
    }
    public boolean isRefreshTokenValid(
            String token,
            UserDetails userDetails) {

        final String email = extractEmail(token);

        return email.equals(userDetails.getUsername())
                && "refresh".equals(extractTokenType(token))
                && isTokenVersionValid(token, userDetails)
                && !isTokenExpired(token)
                && userDetails.isEnabled();
    }
}
