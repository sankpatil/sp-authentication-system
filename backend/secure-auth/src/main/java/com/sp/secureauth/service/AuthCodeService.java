package com.sp.secureauth.service;

import com.sp.secureauth.dto.response.LoginResponse;
import com.sp.secureauth.entity.AuthCode;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.mapper.UserMapper;
import com.sp.secureauth.repository.AuthCodeRepository;
import com.sp.secureauth.repository.UserRepository;
import com.sp.secureauth.security.TokenCipher;
import com.sp.secureauth.security.TokenHasher;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;

@Service
@RequiredArgsConstructor
public class AuthCodeService {

    private final AuthCodeRepository authCodeRepository;
    private final UserRepository userRepository;
    private final UserMapper userMapper;
    private final TokenHasher tokenHasher;
    private final TokenCipher tokenCipher;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final long CODE_EXPIRY_MINUTES = 5;

    /**
     * Creates a one-time authorization code. Only the SHA-256 hash
     * of the code and AES-GCM encrypted tokens are persisted.
     */
    @Transactional
    public String createAuthCode(LoginResponse loginResponse) {

        byte[] randomBytes = new byte[32];
        SECURE_RANDOM.nextBytes(randomBytes);

        String rawCode = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);

        AuthCode authCode = new AuthCode();
        authCode.setCode(tokenHasher.hash(rawCode));
        authCode.setEmail(loginResponse.getEmail());
        authCode.setAccessToken(
                tokenCipher.encrypt(loginResponse.getAccessToken())
        );
        authCode.setRefreshToken(
                tokenCipher.encrypt(loginResponse.getRefreshToken())
        );
        authCode.setExpiresAt(
                LocalDateTime.now().plusMinutes(CODE_EXPIRY_MINUTES)
        );

        authCodeRepository.save(authCode);

        return rawCode;
    }

    /**
     * Exchanges a raw authorization code for the stored JWT pair.
     * Consumption is atomic (conditional UPDATE) so a code can be
     * used exactly once even under concurrent requests. Stored
     * tokens are wiped from the record after a successful exchange.
     */
    @Transactional
    public LoginResponse exchangeAuthCode(String rawCode) {

        String codeHash = tokenHasher.hash(rawCode);

        AuthCode authCode = authCodeRepository.findByCode(codeHash)
                .orElseThrow(() ->
                        new BadCredentialsException("Invalid authorization code"));

        if (authCode.isUsed()
                || authCode.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new BadCredentialsException(
                    "Authorization code is invalid or expired"
            );
        }

        // Atomic single-use consumption - only one concurrent
        // caller can win this conditional update
        if (authCodeRepository.consumeIfUnused(
                authCode.getId(), LocalDateTime.now()) != 1) {
            throw new BadCredentialsException(
                    "Authorization code has already been used"
            );
        }

        String accessToken = tokenCipher.decrypt(authCode.getAccessToken());
        String refreshToken = tokenCipher.decrypt(authCode.getRefreshToken());

        // Wipe stored tokens - they must not remain at rest
        authCode.setAccessToken(null);
        authCode.setRefreshToken(null);
        authCodeRepository.save(authCode);

        User user = userRepository.findByEmail(authCode.getEmail())
                .orElseThrow(() ->
                        new BadCredentialsException("User not found"));

        LoginResponse response = userMapper.toLoginResponse(user);
        response.setAccessToken(accessToken);
        response.setRefreshToken(refreshToken);

        return response;
    }
}
